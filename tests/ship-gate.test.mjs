import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

import {
  EXIT_OK,
  EXIT_FAIL,
  EXIT_REDESIGN_REQUIRED,
  parseGitPorcelainZ,
  computeRepoTreeHash,
  computeR1ToR2Delta,
  resolveContainedPath,
  loadConfig,
  resolveStateDir,
  cmdStatic,
  cmdSmoke,
  cmdAudit,
  cmdAdjudicate,
  cmdSeal,
  cmdReset,
  evaluateSeal,
  validateAdjudication,
  validateRound1Output,
  validateRound2Output,
} from "../scripts/ship-gate.mjs";

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(dir) {
  const run = (args) => {
    const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 0, `git ${args.join(" ")} failed: ${r.stderr}`);
  };
  run(["init", "-q"]);
  run(["config", "user.email", "test@example.com"]);
  run(["config", "user.name", "ShipGate Test"]);
}

function commitAll(dir, msg = "init") {
  const run = (args) => {
    const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 0, `git ${args.join(" ")} failed: ${r.stderr}`);
  };
  run(["add", "-A"]);
  run(["commit", "-q", "-m", msg]);
}

function setupSampleWorkspace({
  protectedPaths = ["frozen"],
  smokeChecks = [
    {
      name: "app-smoke",
      cwd: ".",
      cmd: "node -e \"import('./src/app.js').then(m => { if (typeof m.v !== 'number') process.exit(1); })\"",
    },
  ],
} = {}) {
  const root = makeTempDir("ship-gate-repo-");
  const stateDir = makeTempDir("ship-gate-state-");
  initGitRepo(root);

  fs.writeFileSync(path.join(root, ".gitignore"), "dist/\n");
  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.mkdirSync(path.join(root, "frozen"), { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "sample", type: "module" }));
  fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 1;\n");
  fs.writeFileSync(path.join(root, "frozen", "core.js"), "export const locked = true;\n");
  fs.writeFileSync(
    path.join(root, ".ship-gate.json"),
    JSON.stringify(
      {
        schema: "codex-ship-gate-v2",
        maxCodexRounds: 2,
        repos: [
          {
            name: "sample",
            cwd: ".",
            staticChecks: [
              {
                name: "syntax-check",
                cmd: "node --check src/app.js",
              },
            ],
            protectedPaths,
            domainInvariants: ["No hardcoded case branches."],
          },
        ],
        smokeChecks,
      },
      null,
      2
    )
  );
  commitAll(root);
  const config = loadConfig({ cwd: root });
  const ownedStateDir = resolveStateDir(config, stateDir);
  return { root, stateDir: ownedStateDir, config };
}

test("parseGitPorcelainZ handles normal, spaces, and rename records cleanly", () => {
  const raw = " M src/a b.js\0R  src/new name.js\0src/old name.js\0?? untracked.txt\0";
  const entries = parseGitPorcelainZ(raw);
  assert.deepEqual(entries, [
    { status: " M", path: "src/a b.js", origPath: null },
    { status: "R ", path: "src/new name.js", origPath: "src/old name.js" },
    { status: "??", path: "untracked.txt", origPath: null },
  ]);
});

test("quick tier: 1-byte edit invalidates tree_hash receipt; gitignored output does not", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  try {
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSeal({ config, stateDir, tier: "quick" }), EXIT_OK);

    // Gitignored artifact must NOT invalidate seal
    fs.mkdirSync(path.join(root, "dist"), { recursive: true });
    fs.writeFileSync(path.join(root, "dist", "bundle.js"), "console.log('built');\n");
    assert.equal(cmdSeal({ config, stateDir, tier: "quick" }), EXIT_OK);

    // 1-byte source edit MUST invalidate static + smoke receipts
    fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 2;\n");
    const ev = evaluateSeal({ config, stateDir, tier: "quick" });
    assert.equal(ev.ok, false);
    assert.ok(ev.failures.some((f) => f.includes("[static:sample] STALE_RECEIPT")));
    assert.ok(ev.failures.some((f) => f.includes("[smoke] STALE_RECEIPT")));

    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSeal({ config, stateDir, tier: "quick" }), EXIT_OK);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("F8 & protectedPaths: blocks working-tree, untracked, traversal, AND committed base..HEAD edits", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  try {
    const baseHead = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();

    // Untracked file inside protected dir
    fs.writeFileSync(path.join(root, "frozen", "sneaky.js"), "export const x = 1;\n");
    assert.equal(cmdStatic({ config, stateDir }), EXIT_FAIL);
    fs.rmSync(path.join(root, "frozen", "sneaky.js"));
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);

    // Committed edit under protected path caught when baseRef is provided (F8)
    fs.writeFileSync(path.join(root, "frozen", "core.js"), "export const locked = false;\n");
    commitAll(root, "touch protected");
    assert.equal(cmdStatic({ config, stateDir, baseRef: baseHead }), EXIT_FAIL);
    const ev = evaluateSeal({ config, stateDir, tier: "quick", baseRef: baseHead });
    assert.equal(ev.ok, false);
    assert.ok(ev.failures.some((f) => f.includes("[protectedPaths:sample]") && f.includes("COMMITTED")));

    // Traversal rejected
    const badConfig = structuredClone(config);
    badConfig.repos[0].protectedPaths = ["../outside"];
    assert.equal(cmdStatic({ config: badConfig, stateDir }), EXIT_FAIL);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("F1, F2, F10: R1->R2 delta redacts sensitive files even when HEAD changes, rejects symlink ancestor escape, includes new untracked files", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  const externalSibling = makeTempDir("ship-gate-ext-");
  try {
    fs.writeFileSync(path.join(externalSibling, "leak.txt"), "EXTERNAL_SECRET_MARKER\n");
    fs.mkdirSync(path.join(root, "sub"), { recursive: true });
    fs.writeFileSync(path.join(root, "sub", "leak.txt"), "safe-v1\n");
    fs.writeFileSync(path.join(root, ".env.local"), "TOKEN=OLD_TRACKED_SECRET\n");
    commitAll(root, "add tracked env and sub");

    // Dirty src/app.js at R1
    fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 10;\n");
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 1,
        codexRunner: () => ({
          durationMs: 20,
          parsed: {
            verdict: "ISSUES_FOUND",
            summary: "Found F1.",
            findings: [{ id: "F1", severity: "P1", category: "correctness", file: "src/app.js", line: 1, claim: "Wrong v", repro_hint: "check v" }],
          },
        }),
      }),
      EXIT_FAIL
    );

    // Commit a sensitive .env.local change (HEAD advances!) + create new untracked file + replace sub/ with symlink to external dir
    fs.writeFileSync(path.join(root, ".env.local"), "TOKEN=NEW_TRACKED_SECRET\n");
    commitAll(root, "rotate env");
    fs.writeFileSync(path.join(root, "src", "brand-new.js"), "export const fresh = true;\n");
    fs.rmSync(path.join(root, "sub"), { recursive: true, force: true });
    fs.symlinkSync(externalSibling, path.join(root, "sub"));

    // Verify resolveContainedPath blocks symlink ancestor (F2)
    assert.equal(resolveContainedPath(root, "sub/leak.txt").ok, false);

    // Adjudicate and run R2; capture prompt
    assert.equal(cmdAdjudicate({ config, stateDir, repoName: "sample", init: true }), EXIT_OK);
    const receipt = JSON.parse(fs.readFileSync(path.join(stateDir, "receipt.json"), "utf8"));
    const runId = receipt.auditsByRepo.sample.runId;
    const adjPath = path.join(stateDir, "audits", fs.readdirSync(path.join(stateDir, "audits"))[0], runId, "adjudication.json");
    const adj = JSON.parse(fs.readFileSync(adjPath, "utf8"));
    adj.dispositions[0].status = "FIXED";
    adj.dispositions[0].fix_summary = "Committed update and added new helper.";
    adj.dispositions[0].repro_test = "tests/app.test.mjs#check";
    fs.writeFileSync(adjPath, JSON.stringify(adj, null, 2));
    assert.equal(cmdAdjudicate({ config, stateDir, repoName: "sample", filePath: adjPath }), EXIT_OK);
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

    let capturedPrompt = "";
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 2,
        codexRunner: ({ prompt }) => {
          capturedPrompt = prompt;
          return {
            durationMs: 20,
            parsed: { summary: "Closed.", reopened_ids: [], disputed_rejections: [], new_regressions: [] },
          };
        },
      }),
      EXIT_OK
    );

    assert.ok(!capturedPrompt.includes("OLD_TRACKED_SECRET"), "F1: must not leak old tracked .env secret when HEAD advances");
    assert.ok(!capturedPrompt.includes("NEW_TRACKED_SECRET"), "F1: must not leak new tracked .env secret when HEAD advances");
    assert.ok(!capturedPrompt.includes("EXTERNAL_SECRET_MARKER"), "F2: must not follow symlink ancestor outside repo");
    assert.ok(capturedPrompt.includes("src/brand-new.js"), "F10: must include new untracked file even when HEAD advances");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(externalSibling, { recursive: true, force: true });
  }
});

test("F3: reset & --state-dir refuse workspace overlap and non-owned directories", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  const nonOwnedDir = makeTempDir("ship-gate-foreign-");
  try {
    fs.writeFileSync(path.join(nonOwnedDir, "important.txt"), "keep me");
    assert.throws(() => resolveStateDir(config, root), /Unsafe state directory/);
    assert.throws(() => resolveStateDir(config, nonOwnedDir), /not owned by codex-ship-gate/);
    assert.equal(cmdReset({ stateDir: nonOwnedDir }), EXIT_FAIL);
    assert.ok(fs.existsSync(path.join(nonOwnedDir, "important.txt")), "foreign files must never be deleted");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(nonOwnedDir, { recursive: true, force: true });
  }
});

test("F4, F5, F6, F9, F21, F22: latched exit 42, adjudication invalidates R2, strict output/scope validation, duplicate IDs rejected", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  try {
    fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 99;\n");
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

    // F6: malformed R1 output (`[]`) MUST fail, never turn into CLEAN
    assert.equal(
      cmdAudit({ config, stateDir, round: 1, codexRunner: () => ({ durationMs: 5, parsed: [] }) }),
      EXIT_FAIL
    );

    // F21: duplicate R1 finding IDs MUST fail validation
    const dupCheck = validateRound1Output({
      verdict: "ISSUES_FOUND",
      summary: "dup",
      findings: [
        { id: "F1", severity: "P1", category: "correctness", file: "a.js", line: 1, claim: "one", repro_hint: "r1" },
        { id: "F1", severity: "P1", category: "correctness", file: "b.js", line: 2, claim: "two", repro_hint: "r2" },
      ],
    });
    assert.equal(dupCheck.ok, false);

    // Valid R1 with F1 + F2
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 1,
        codexRunner: () => ({
          durationMs: 10,
          parsed: {
            verdict: "CLEAN",
            summary: "Two P1s.",
            findings: [
              { id: "F1", severity: "P1", category: "correctness", file: "src/app.js", line: 1, claim: "Bad v", repro_hint: "check" },
              { id: "F2", severity: "P1", category: "observability", file: "src/app.js", line: 1, claim: "Nit", repro_hint: "log" },
            ],
          },
        }),
      }),
      EXIT_FAIL
    );

    // F22: missing runId or non-string object evidence rejected
    const adjObjCheck = validateAdjudication(
      [{ id: "F1", severity: "P1" }],
      { dispositions: [{ id: "F1", status: "REJECTED", evidence: {} }] }
    );
    assert.equal(adjObjCheck.ok, false);

    assert.equal(cmdAdjudicate({ config, stateDir, repoName: "sample", init: true }), EXIT_OK);
    const receipt1 = JSON.parse(fs.readFileSync(path.join(stateDir, "receipt.json"), "utf8"));
    const runId = receipt1.auditsByRepo.sample.runId;
    const adjPath = path.join(stateDir, "audits", fs.readdirSync(path.join(stateDir, "audits"))[0], runId, "adjudication.json");
    const adjDoc = JSON.parse(fs.readFileSync(adjPath, "utf8"));
    adjDoc.dispositions[0].status = "FIXED";
    adjDoc.dispositions[0].fix_summary = "Updated v to 42 cleanly.";
    adjDoc.dispositions[0].repro_test = "tests/app.test.mjs#v42";
    adjDoc.dispositions[1].status = "REJECTED";
    adjDoc.dispositions[1].evidence = "Verified caller middleware emits structured diagnostics.";
    fs.writeFileSync(adjPath, JSON.stringify(adjDoc, null, 2));
    assert.equal(cmdAdjudicate({ config, stateDir, repoName: "sample", filePath: adjPath }), EXIT_OK);

    // Apply fix and pass static + smoke
    fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 42;\n");
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

    // F9: R2 with unknown reopened ID fails with INVALID_R2_OUTPUT (EXIT_FAIL, not false 42 or PASS)
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 2,
        codexRunner: () => ({
          durationMs: 10,
          parsed: {
            summary: "hallucinated id",
            reopened_ids: [{ id: "F999", file: "src/app.js", line: 1, reason: "bogus", repro_hint: "none" }],
            disputed_rejections: [],
            new_regressions: [],
          },
        }),
      }),
      EXIT_FAIL
    );

    // F9: out-of-scope regression on untouched file is ignored by scope lock, allowing R2 PASS
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 2,
        codexRunner: () => ({
          durationMs: 10,
          parsed: {
            summary: "Clean R2 except out-of-scope file.",
            reopened_ids: [],
            disputed_rejections: [],
            new_regressions: [
              { id: "R2-1", severity: "P1", category: "correctness", file: "frozen/core.js", line: 1, claim: "unrelated legacy", repro_hint: "old" },
            ],
          },
        }),
      }),
      EXIT_OK
    );
    assert.equal(cmdSeal({ config, stateDir, tier: "full" }), EXIT_OK);

    // F5: replacing adjudication after R2 PASS MUST invalidate R2 and fail seal!
    adjDoc.dispositions[1].evidence = "Updated counter-evidence after R2 already ran.";
    fs.writeFileSync(adjPath, JSON.stringify(adjDoc, null, 2));
    assert.equal(cmdAdjudicate({ config, stateDir, repoName: "sample", filePath: adjPath }), EXIT_OK);
    const evAfterReplace = evaluateSeal({ config, stateDir, tier: "full" });
    assert.equal(evAfterReplace.ok, false);
    assert.ok(evAfterReplace.failures.some((f) => f.includes("R2_NOT_RUN")));

    // F4: R2 triggers exit 42 -> latched! Neither R2 retry nor R1 retry may clear exit 42 until explicit reset
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 2,
        codexRunner: () => ({
          durationMs: 10,
          parsed: {
            summary: "F1 still broken.",
            reopened_ids: [{ id: "F1", file: "src/app.js", line: 1, reason: "Still fails", repro_hint: "run test" }],
            disputed_rejections: [],
            new_regressions: [],
          },
        }),
      }),
      EXIT_REDESIGN_REQUIRED
    );
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 2,
        codexRunner: () => ({ durationMs: 5, parsed: { summary: "retry", reopened_ids: [], disputed_rejections: [], new_regressions: [] } }),
      }),
      EXIT_REDESIGN_REQUIRED
    );
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 1,
        codexRunner: () => ({ durationMs: 5, parsed: { verdict: "CLEAN", summary: "retry", findings: [] } }),
      }),
      EXIT_REDESIGN_REQUIRED
    );
    assert.equal(cmdSeal({ config, stateDir, tier: "full" }), EXIT_REDESIGN_REQUIRED);

    // Explicit reset clears the latch
    assert.equal(cmdReset({ stateDir }), EXIT_OK);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("F7, F11, F13, F14, F15, F16, F18, F19: base binding, subdir cwd, assume-unchanged, duplicate names, contract hash, R1 retry preservation, post-audit mutation, configured smoke skip", () => {
  const root = makeTempDir("ship-gate-edge-");
  const stateDir = makeTempDir("ship-gate-edge-state-");
  try {
    initGitRepo(root);
    fs.mkdirSync(path.join(root, "packages", "web"), { recursive: true });
    fs.writeFileSync(path.join(root, "packages", "web", "index.js"), "export const n = 1;\n");
    commitAll(root, "c1");
    const c1 = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();
    fs.writeFileSync(path.join(root, "packages", "web", "index.js"), "export const n = 2;\n");
    commitAll(root, "c2");
    const c2 = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();

    // F14: duplicate repo names rejected by loadConfig
    const dupCfgPath = path.join(root, ".ship-gate-dup.json");
    fs.writeFileSync(
      dupCfgPath,
      JSON.stringify({
        repos: [
          { name: "dup", cwd: "." },
          { name: "dup", cwd: "packages/web" },
        ],
      })
    );
    assert.throws(() => loadConfig({ configPath: dupCfgPath }), /duplicate repo name/);
    fs.rmSync(dupCfgPath);

    // F11: subdir repo cwd hashes actual file bytes (not MISSING)
    const subDir = path.join(root, "packages", "web");
    fs.writeFileSync(path.join(subDir, "index.js"), "export const n = 3;\n");
    const h1 = computeRepoTreeHash(subDir).treeHash;
    fs.writeFileSync(path.join(subDir, "index.js"), "export const n = 4;\n");
    const h2 = computeRepoTreeHash(subDir).treeHash;
    assert.notEqual(h1, h2, "F11: subdir repo edits must change tree hash");

    // F13: assume-unchanged tracked file edit still changes tree hash
    commitAll(root, "c3");
    spawnSync("git", ["update-index", "--assume-unchanged", "packages/web/index.js"], { cwd: root });
    const ha1 = computeRepoTreeHash(subDir).treeHash;
    fs.writeFileSync(path.join(subDir, "index.js"), "export const n = 999;\n");
    const ha2 = computeRepoTreeHash(subDir).treeHash;
    assert.notEqual(ha1, ha2, "F13: assume-unchanged edits must change tree hash");
    spawnSync("git", ["update-index", "--no-assume-unchanged", "packages/web/index.js"], { cwd: root });
    fs.writeFileSync(path.join(subDir, "index.js"), "export const n = 4;\n");

    // External config for F15 (contract hash) + F7 (base binding) + F19 (cannot skip configured smoke)
    const extCfgDir = makeTempDir("ship-gate-extcfg-");
    const extCfgPath = path.join(extCfgDir, "gate.json");
    const writeExtCfg = (smokeCmd) =>
      fs.writeFileSync(
        extCfgPath,
        JSON.stringify({
          repos: [{ name: "web", cwd: subDir, staticChecks: [{ name: "chk", cmd: "node --check index.js" }] }],
          smokeChecks: [{ name: "smk", cwd: subDir, cmd: smokeCmd }],
        })
      );
    writeExtCfg("node --check index.js");
    const cfg = loadConfig({ configPath: extCfgPath });
    const ownedState = resolveStateDir(cfg, stateDir);

    // F19: cannot skip smoke when smokeChecks are configured
    assert.equal(cmdSmoke({ config: cfg, stateDir: ownedState, skipReason: "Trying to skip configured smoke." }), EXIT_FAIL);

    assert.equal(cmdStatic({ config: cfg, stateDir: ownedState }), EXIT_OK);
    assert.equal(cmdSmoke({ config: cfg, stateDir: ownedState }), EXIT_OK);

    // F7: invalid --base fails seal instead of skipping audit
    const badBaseEv = evaluateSeal({ config: cfg, stateDir: ownedState, tier: "full", baseRef: "nonexistent-ref-xyz" });
    assert.equal(badBaseEv.ok, false);
    assert.ok(badBaseEv.failures.some((f) => f.includes("INVALID_BASE_REF")));

    // F7: CLEAN audit on c2..HEAD must NOT certify c1..HEAD
    assert.equal(
      cmdAudit({
        config: cfg,
        stateDir: ownedState,
        round: 1,
        baseRef: c2,
        codexRunner: () => ({ durationMs: 5, parsed: { verdict: "CLEAN", summary: "clean", findings: [] } }),
      }),
      EXIT_OK
    );
    assert.equal(cmdSeal({ config: cfg, stateDir: ownedState, tier: "full", baseRef: c2 }), EXIT_OK);
    const widerEv = evaluateSeal({ config: cfg, stateDir: ownedState, tier: "full", baseRef: c1 });
    assert.equal(widerEv.ok, false);
    assert.ok(widerEv.failures.some((f) => f.includes("BASE_MISMATCH")));

    // F15: changing external config command invalidates old receipts
    writeExtCfg("node -e 'process.exit(1)'");
    const cfgChanged = loadConfig({ configPath: extCfgPath });
    const staleContractEv = evaluateSeal({ config: cfgChanged, stateDir: ownedState, tier: "quick" });
    assert.equal(staleContractEv.ok, false);
    assert.ok(staleContractEv.failures.some((f) => f.includes("STALE_CONTRACT")));

    // F18: worktree mutated during audit fails audit
    writeExtCfg("node --check index.js");
    const cfg2 = loadConfig({ configPath: extCfgPath });
    assert.equal(cmdStatic({ config: cfg2, stateDir: ownedState }), EXIT_OK);
    assert.equal(
      cmdAudit({
        config: cfg2,
        stateDir: ownedState,
        round: 1,
        baseRef: c2,
        codexRunner: () => {
          fs.writeFileSync(path.join(subDir, "index.js"), "export const n = 555;\n");
          return { durationMs: 5, parsed: { verdict: "CLEAN", summary: "clean", findings: [] } };
        },
      }),
      EXIT_FAIL
    );

    fs.rmSync(extCfgDir, { recursive: true, force: true });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("F12: dirty nested git repo / submodule further edits invalidate parent tree hash", () => {
  const parent = makeTempDir("ship-gate-parent-");
  try {
    initGitRepo(parent);
    const sub = path.join(parent, "vendor-sub");
    fs.mkdirSync(sub);
    initGitRepo(sub);
    fs.writeFileSync(path.join(sub, "lib.js"), "export const s = 1;\n");
    commitAll(sub, "sub init");
    fs.writeFileSync(path.join(parent, "README.md"), "hi\n");
    commitAll(parent, "parent init");

    // Dirty submodule once, hash, then edit submodule again without committing
    fs.writeFileSync(path.join(sub, "lib.js"), "export const s = 2;\n");
    const pHash1 = computeRepoTreeHash(parent).treeHash;
    fs.writeFileSync(path.join(sub, "lib.js"), "export const s = 3;\n");
    const pHash2 = computeRepoTreeHash(parent).treeHash;
    assert.notEqual(pHash1, pHash2, "F12: further edits inside dirty submodule must invalidate parent hash");
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
});

test("F16, F17, F25, F28: failing R1 retry preserves prior snapshot, sibling receipt slices survive updates, standalone tsconfig auto-detection, external --file does not chmod parent", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  const sharedParent = makeTempDir("ship-gate-shared-");
  const tsOnlyDir = makeTempDir("ship-gate-tsonly-");
  try {
    fs.chmodSync(sharedParent, 0o755);
    fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 11;\n");
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

    // Record R1 run A
    assert.equal(
      cmdAudit({
        config,
        stateDir,
        round: 1,
        codexRunner: () => ({
          durationMs: 5,
          parsed: {
            verdict: "ISSUES_FOUND",
            summary: "R1-A",
            findings: [{ id: "F1", severity: "P1", category: "correctness", file: "src/app.js", line: 1, claim: "bad", repro_hint: "x" }],
          },
        }),
      }),
      EXIT_FAIL
    );
    const rA = JSON.parse(fs.readFileSync(path.join(stateDir, "receipt.json"), "utf8"));
    const snapPathA = rA.auditsByRepo.sample.r1.snapshot.manifest["src/app.js"].snapPath;
    const snapBytesA = fs.readFileSync(snapPathA, "utf8");

    // F16: Edit file and run a failing R1 retry -> original receipt & snapshot bytes MUST stay intact!
    fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 22;\n");
    assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
    assert.throws(
      () =>
        cmdAudit({
          config,
          stateDir,
          round: 1,
          codexRunner: () => {
            throw new Error("simulated codex crash");
          },
        }),
      /simulated codex crash/
    );
    const rAfterCrash = JSON.parse(fs.readFileSync(path.join(stateDir, "receipt.json"), "utf8"));
    assert.equal(rAfterCrash.auditsByRepo.sample.runId, rA.auditsByRepo.sample.runId);
    assert.equal(fs.readFileSync(snapPathA, "utf8"), snapBytesA, "F16: failed R1 retry must not clobber prior snapshot");

    // F17: cmdSmoke updates smoke slice without erasing auditsByRepo slice
    assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);
    const rAfterSmoke = JSON.parse(fs.readFileSync(path.join(stateDir, "receipt.json"), "utf8"));
    assert.equal(rAfterSmoke.auditsByRepo.sample.runId, rA.auditsByRepo.sample.runId, "F17: smoke must preserve audit slice");

    // F25: --init --file inside an external directory must NOT chmod that external directory to 0700
    const customAdj = path.join(sharedParent, "custom-adj.json");
    assert.equal(cmdAdjudicate({ config, stateDir, repoName: "sample", init: true, filePath: customAdj }), EXIT_OK);
    assert.equal(fs.statSync(sharedParent).mode & 0o777, 0o755, "F25: external parent dir permissions must remain untouched");

    // F28: standalone tsconfig.json auto-detection without package.json
    initGitRepo(tsOnlyDir);
    fs.writeFileSync(path.join(tsOnlyDir, "tsconfig.json"), JSON.stringify({ compilerOptions: { noEmit: true } }));
    commitAll(tsOnlyDir);
    const tsCfg = loadConfig({ cwd: tsOnlyDir });
    assert.equal(tsCfg.schema, "auto-detected");
    assert.deepEqual(
      tsCfg.repos[0].staticChecks.map((c) => c.name),
      ["typecheck"]
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(sharedParent, { recursive: true, force: true });
    fs.rmSync(tsOnlyDir, { recursive: true, force: true });
  }
});

test("R2-1, R2-2, F6 extra keys, F15 timeout contract, F19 --cmd override block", () => {
  const { root, stateDir, config } = setupSampleWorkspace();
  const nonGitDir = makeTempDir("ship-gate-nongit-");
  const nonGitState = makeTempDir("ship-gate-nongit-state-");
  try {
    // R2-1: replacing tracked file with directory containing untracked file MUST NOT infinitely recurse
    fs.writeFileSync(path.join(root, "feature"), "tracked file\n");
    commitAll(root, "add feature file");
    fs.rmSync(path.join(root, "feature"));
    fs.mkdirSync(path.join(root, "feature"));
    fs.writeFileSync(path.join(root, "feature", "new.js"), "export const z = 1;\n");
    const hDir = computeRepoTreeHash(root);
    assert.ok(hDir.treeHash.length === 64, "R2-1: hash must complete cleanly without recursion");

    // F19: --cmd override refused when smokeChecks are configured
    assert.equal(cmdSmoke({ config, stateDir, overrideCmd: "node -e 'process.exit(0)'" }), EXIT_FAIL);

    // F6: extra properties rejected by both runtime validators
    assert.equal(
      validateRound1Output({ verdict: "CLEAN", summary: "ok", findings: [], extraKey: true }).ok,
      false
    );
    assert.equal(
      validateRound2Output(
        { summary: "ok", reopened_ids: [], disputed_rejections: [], new_regressions: [], extraKey: 1 },
        { fixedIds: new Set(), rejectedBlockingIds: new Set(), changedFiles: [] }
      ).ok,
      false
    );

    // F15: changing cmdTimeoutMs changes contractHash
    const cfgCopyPath = path.join(root, ".ship-gate-timeout.json");
    fs.writeFileSync(cfgCopyPath, JSON.stringify({ repos: [{ name: "a", cwd: "." }], cmdTimeoutMs: 5000 }));
    const t1 = loadConfig({ configPath: cfgCopyPath }).contractHash;
    fs.writeFileSync(cfgCopyPath, JSON.stringify({ repos: [{ name: "a", cwd: "." }], cmdTimeoutMs: 100 }));
    const t2 = loadConfig({ configPath: cfgCopyPath }).contractHash;
    assert.notEqual(t1, t2, "F15: timeout change must change contractHash");

    // R2-2: non-Git Round 2 MUST NOT drop valid P1 new_regressions as out-of-scope
    fs.writeFileSync(path.join(nonGitDir, "mod.js"), "export const x = 1;\n");
    fs.writeFileSync(
      path.join(nonGitDir, ".ship-gate.json"),
      JSON.stringify({
        repos: [{ name: "ng", cwd: ".", staticChecks: [{ name: "chk", cmd: "node --check mod.js" }] }],
        smokeChecks: [{ name: "smk", cwd: ".", cmd: "node --check mod.js" }],
      })
    );
    const ngCfg = loadConfig({ cwd: nonGitDir });
    const ngOwnedState = resolveStateDir(ngCfg, nonGitState);
    assert.equal(cmdStatic({ config: ngCfg, stateDir: ngOwnedState }), EXIT_OK);
    assert.equal(cmdSmoke({ config: ngCfg, stateDir: ngOwnedState }), EXIT_OK);
    assert.equal(
      cmdAudit({
        config: ngCfg,
        stateDir: ngOwnedState,
        round: 1,
        codexRunner: () => ({
          durationMs: 5,
          parsed: {
            verdict: "ISSUES_FOUND",
            summary: "P1 in mod.js",
            findings: [{ id: "F1", severity: "P1", category: "correctness", file: "mod.js", line: 1, claim: "bug", repro_hint: "run" }],
          },
        }),
      }),
      EXIT_FAIL
    );
    assert.equal(cmdAdjudicate({ config: ngCfg, stateDir: ngOwnedState, repoName: "ng", init: true }), EXIT_OK);
    const ngReceipt = JSON.parse(fs.readFileSync(path.join(ngOwnedState, "receipt.json"), "utf8"));
    const ngRunId = ngReceipt.auditsByRepo.ng.runId;
    const ngAdjPath = path.join(ngOwnedState, "audits", fs.readdirSync(path.join(ngOwnedState, "audits"))[0], ngRunId, "adjudication.json");
    const ngAdj = JSON.parse(fs.readFileSync(ngAdjPath, "utf8"));
    ngAdj.dispositions[0].status = "FIXED";
    ngAdj.dispositions[0].fix_summary = "Fixed export value in mod.js.";
    ngAdj.dispositions[0].repro_test = "node --check mod.js";
    fs.writeFileSync(ngAdjPath, JSON.stringify(ngAdj, null, 2));
    assert.equal(cmdAdjudicate({ config: ngCfg, stateDir: ngOwnedState, repoName: "ng", filePath: ngAdjPath }), EXIT_OK);

    fs.writeFileSync(path.join(nonGitDir, "mod.js"), "export const x = 2;\n");
    assert.equal(cmdStatic({ config: ngCfg, stateDir: ngOwnedState }), EXIT_OK);
    assert.equal(
      cmdAudit({
        config: ngCfg,
        stateDir: ngOwnedState,
        round: 2,
        codexRunner: () => ({
          durationMs: 5,
          parsed: {
            summary: "New P1 regression in mod.js",
            reopened_ids: [],
            disputed_rejections: [],
            new_regressions: [
              { id: "R2-1", severity: "P1", category: "regression", file: "mod.js", line: 1, claim: "New bug", repro_hint: "run" },
            ],
          },
        }),
      }),
      EXIT_REDESIGN_REQUIRED
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(nonGitDir, { recursive: true, force: true });
    fs.rmSync(nonGitState, { recursive: true, force: true });
  }
});
