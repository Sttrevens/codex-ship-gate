import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  EXIT_FAIL,
  EXIT_OK,
  EXIT_USAGE,
  classifyDiffPath,
  cmdAdjudicate,
  cmdAudit,
  cmdSeal,
  cmdSmoke,
  cmdStatic,
  evaluateSeal,
  loadConfig,
  measureRepoDiffBudget,
  parseGitNumstatZ,
  resolveStateDir,
} from "../scripts/ship-gate.mjs";

const CLI = fileURLToPath(new URL("../scripts/ship-gate.mjs", import.meta.url));

function makeLines(count, prefix = "export const line_") {
  return Array.from({ length: count }, (_, i) => `${prefix}${i} = ${i};`).join("\n") + "\n";
}

function initGitRepo(dir) {
  for (const args of [
    ["init", "-q"],
    ["config", "user.email", "budget@example.com"],
    ["config", "user.name", "Budget Test"],
  ]) {
    const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 0, `git ${args.join(" ")} failed: ${r.stderr}`);
  }
}

function commitAll(dir, msg) {
  for (const args of [
    ["add", "-A"],
    ["commit", "-q", "-m", msg],
  ]) {
    const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 0, `git ${args.join(" ")} failed: ${r.stderr}`);
  }
}

function setupBudgetRepo(diffBudget = undefined) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ship-gate-budget-repo-"));
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "ship-gate-budget-state-"));
  initGitRepo(root);

  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.mkdirSync(path.join(root, "tests"), { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "budget-sample", type: "module" }));
  fs.writeFileSync(path.join(root, "src", "app.js"), "export const v = 1;\n");
  fs.writeFileSync(
    path.join(root, ".ship-gate.json"),
    JSON.stringify(
      {
        schema: "codex-ship-gate-v2",
        maxCodexRounds: 2,
        ...(diffBudget ? { diffBudget } : {}),
        repos: [
          {
            name: "sample",
            cwd: ".",
            staticChecks: [{ name: "syntax", cmd: "node --check src/app.js" }],
            protectedPaths: [],
            domainInvariants: [],
          },
        ],
        smokeChecks: [
          {
            name: "app-smoke",
            cwd: ".",
            cmd: "node -e \"import('./src/app.js').then(m => { if (typeof m.v !== 'number') process.exit(1); })\"",
          },
        ],
      },
      null,
      2
    )
  );
  commitAll(root, "init");
  const config = loadConfig({ cwd: root });
  const ownedStateDir = resolveStateDir(config, stateDir);
  return { root, stateDir: ownedStateDir, config };
}

test("parseGitNumstatZ handles normal, spaces, binary, and -M rename records", () => {
  const raw =
    "12\t4\tsrc/a b.js\0" +
    "-\t-\tassets/logo.png\0" +
    "0\t0\t\0src/old.js\0src/new.js\0" +
    "5\t2\t\0src/foo.js\0src/bar.js\0";
  assert.deepEqual(parseGitNumstatZ(raw), [
    { path: "src/a b.js", origPath: null, added: 12, deleted: 4, binary: false },
    { path: "assets/logo.png", origPath: null, added: 0, deleted: 0, binary: true },
    { path: "src/new.js", origPath: "src/old.js", added: 0, deleted: 0, binary: false },
    { path: "src/bar.js", origPath: "src/foo.js", added: 5, deleted: 2, binary: false },
  ]);
});

test("classifyDiffPath separates prod, test, doc, lockfiles, generated, sensitive, and custom patterns", () => {
  assert.equal(classifyDiffPath("src/engine.mjs"), "prod");
  assert.equal(classifyDiffPath("cloud/migrations/0005.sql"), "prod");
  assert.equal(classifyDiffPath("tests/engine.test.mjs"), "test");
  assert.equal(classifyDiffPath("src/foo.spec.ts"), "test");
  assert.equal(classifyDiffPath("pkg/test_parser.py"), "test");
  assert.equal(classifyDiffPath("README.md"), "doc");
  assert.equal(classifyDiffPath("docs/architecture.mdx"), "doc");
  assert.equal(classifyDiffPath("package-lock.json"), "excluded");
  assert.equal(classifyDiffPath("sub/pnpm-lock.yaml"), "excluded");
  assert.equal(classifyDiffPath("dist/bundle.min.js"), "excluded");
  assert.equal(classifyDiffPath("vendor/lib/foo.go"), "excluded");
  assert.equal(classifyDiffPath(".env.local"), "excluded");
  assert.equal(classifyDiffPath("certs/server.pem"), "excluded");
  assert.equal(classifyDiffPath("src/generated/schema.json", ["src/generated/**"]), "excluded");
  assert.equal(classifyDiffPath("assets/map.manifest.json", ["*.manifest.json"]), "excluded");
});

test("diffBudget config defaults, contractHash rules (warn excluded, max/exclude included), and validation", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "diff-budget-cfg-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const cfgPath = path.join(root, ".ship-gate.json");
  const load = (extra) => {
    fs.writeFileSync(cfgPath, JSON.stringify({ repos: [{ name: "sample" }], ...extra }));
    return loadConfig({ configPath: cfgPath });
  };

  const defaults = load({});
  assert.deepEqual(defaults.diffBudget, { warnProdLines: 400, maxProdLines: 800, excludePatterns: [] });

  // Changing warnProdLines alone preserves contractHash
  assert.equal(load({ diffBudget: { warnProdLines: 250 } }).contractHash, defaults.contractHash);

  // Changing maxProdLines or excludePatterns invalidates contractHash
  assert.notEqual(load({ diffBudget: { maxProdLines: 600 } }).contractHash, defaults.contractHash);
  assert.notEqual(load({ diffBudget: { excludePatterns: ["generated/**"] } }).contractHash, defaults.contractHash);

  // Validation errors
  assert.throws(() => load({ diffBudget: { warnProdLines: 0 } }), /positive integer/);
  assert.throws(() => load({ diffBudget: { warnProdLines: 500, maxProdLines: 300 } }), /maxProdLines.*>= warnProdLines/);
  assert.throws(() => load({ diffBudget: { excludePatterns: [""] } }), /non-empty string/);
});

test("measureRepoDiffBudget excludes tests, docs, lockfiles, pure renames, and sensitive files from prodLines", (t) => {
  const { root, config } = setupBudgetRepo({ warnProdLines: 20, maxProdLines: 40 });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  // Commit a large tracked file first so we can pure-rename it
  fs.writeFileSync(path.join(root, "src", "legacy.js"), makeLines(100, "export const old_"));
  commitAll(root, "add legacy");

  // 1. Pure rename of 100-line file -> 0 prod lines
  assert.equal(spawnSync("git", ["mv", "src/legacy.js", "src/moved.js"], { cwd: root }).status, 0);
  // 2. Huge test, doc, lockfile, binary, and sensitive untracked files -> 0 prod lines
  fs.writeFileSync(path.join(root, "tests", "big.test.mjs"), makeLines(500, "const t_"));
  fs.writeFileSync(path.join(root, "GUIDE.md"), makeLines(300, "# section "));
  fs.writeFileSync(path.join(root, "package-lock.json"), makeLines(900, "// lock "));
  fs.writeFileSync(path.join(root, "asset.bin"), Buffer.from([0x00, 0x01, 0x02, 0x03]));
  fs.writeFileSync(path.join(root, ".env.local"), "API_SECRET=super-secret-value\n".repeat(200));
  // 3. Small actual production edit (10 lines)
  fs.writeFileSync(path.join(root, "src", "feature.js"), makeLines(10, "export const feat_"));

  const stats = measureRepoDiffBudget(config.repos[0], null, config.diffBudget);
  assert.equal(stats.available, true);
  assert.equal(stats.prodLines, 10);
  assert.equal(stats.prodFiles, 2); // src/moved.js (0 lines) + src/feature.js (10 lines)
  assert.equal(stats.testLines, 500);
  assert.equal(stats.docLines, 300);
  assert.equal(stats.excludedFiles, 3); // package-lock.json + asset.bin + .env.local
  assert.equal(stats.band, "OK");
  assert.ok(!stats.topProdFiles.some((f) => f.path.includes(".env")));
});

test("audit enforces WARN band, blocks >maxProdLines before invoking Codex, and records --allow-large-diff verbatim in seal", (t) => {
  const { root, stateDir, config } = setupBudgetRepo({ warnProdLines: 15, maxProdLines: 30 });
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  });

  // 1. WARN band (20 prod lines): invokes Codex and injects diff summary into Round 1 prompt
  fs.writeFileSync(path.join(root, "src", "warn-mod.js"), makeLines(20, "export const w_"));
  assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
  assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

  let capturedPrompt = "";
  let codexCalls = 0;
  const r1Warn = cmdAudit({
    config,
    stateDir,
    round: 1,
    codexRunner: ({ prompt }) => {
      codexCalls++;
      capturedPrompt = prompt;
      return {
        durationMs: 10,
        parsed: { verdict: "CLEAN", summary: "Warn-sized slice clean.", findings: [] },
      };
    },
  });
  assert.equal(r1Warn, EXIT_OK);
  assert.equal(codexCalls, 1);
  assert.match(capturedPrompt, /Effective Diff Scope Summary/);
  assert.match(capturedPrompt, /Production code: 20 changed lines/);
  assert.match(capturedPrompt, /src\/warn-mod\.js/);

  // 2. BLOCK band (45 prod lines > 30): MUST fail fast WITHOUT calling Codex
  fs.writeFileSync(path.join(root, "src", "huge-mod.js"), makeLines(45, "export const h_"));
  assert.equal(cmdStatic({ config, stateDir }), EXIT_OK);
  assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);

  const r1Blocked = cmdAudit({
    config,
    stateDir,
    round: 1,
    codexRunner: () => {
      codexCalls++;
      throw new Error("Codex must not be invoked when DIFF_TOO_LARGE blocks");
    },
  });
  assert.equal(r1Blocked, EXIT_FAIL);
  assert.equal(codexCalls, 1);

  // 3. Placeholder --allow-large-diff is rejected with EXIT_USAGE
  assert.equal(
    cmdAudit({ config, stateDir, round: 1, allowLargeDiff: "ok", codexRunner: () => ({ durationMs: 1, parsed: {} }) }),
    EXIT_USAGE
  );

  // 4. Concrete --allow-large-diff unblocks Round 1 and surfaces verbatim in seal
  const reason = "Cohesive initial renderer module; splitting breaks compile boundary.";
  const r1Override = cmdAudit({
    config,
    stateDir,
    round: 1,
    allowLargeDiff: reason,
    codexRunner: () => {
      codexCalls++;
      return {
        durationMs: 10,
        parsed: { verdict: "CLEAN", summary: "Override diff audited cleanly.", findings: [] },
      };
    },
  });
  assert.equal(r1Override, EXIT_OK);
  assert.equal(codexCalls, 2);

  const ev = evaluateSeal({ config, stateDir, tier: "full" });
  assert.equal(ev.ok, true);
  assert.equal(ev.largeDiffOverrides.length, 1);
  assert.equal(ev.largeDiffOverrides[0].reason, reason);
  assert.equal(ev.largeDiffOverrides[0].prodLines, 65); // 20 + 45

  // Verify CLI seal prints the override verbatim
  const sealCli = spawnSync(
    process.execPath,
    [CLI, "seal", "--cwd", root, "--state-dir", stateDir, "--tier", "full"],
    { cwd: root, encoding: "utf8" }
  );
  assert.equal(sealCli.status, 0, sealCli.stderr);
  assert.match(sealCli.stdout, /TRANSPARENCY · LARGE DIFF OVERRIDES \(1\)/);
  assert.match(sealCli.stdout, /Cohesive initial renderer module/);
  assert.match(sealCli.stdout, /VERDICT: SHIP_GATE_PASS/);
});

test("committed branch diff with --base counts committed + working-tree delta once and allows unborn HEAD", (t) => {
  const { root, stateDir, config } = setupBudgetRepo({ warnProdLines: 10, maxProdLines: 25 });
  const unbornRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ship-gate-unborn-"));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(unbornRoot, { recursive: true, force: true });
  });

  const baseSha = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();
  fs.writeFileSync(path.join(root, "src", "step1.js"), makeLines(15, "export const a_"));
  commitAll(root, "slice 1");
  fs.writeFileSync(path.join(root, "src", "step2.js"), makeLines(15, "export const b_"));
  commitAll(root, "slice 2");

  // Full range baseSha..HEAD has 30 prod lines (> max 25) -> blocked without override
  assert.equal(cmdStatic({ config, stateDir, baseRef: baseSha }), EXIT_OK);
  assert.equal(cmdSmoke({ config, stateDir }), EXIT_OK);
  assert.equal(
    cmdAudit({ config, stateDir, round: 1, baseRef: baseSha, codexRunner: () => { throw new Error("should block"); } }),
    EXIT_FAIL
  );

  // Auditing just the latest commit HEAD~1..HEAD has only 15 prod lines (<= 25) -> allowed!
  assert.equal(cmdStatic({ config, stateDir, baseRef: "HEAD~1" }), EXIT_OK);
  const sliceAudit = cmdAudit({
    config,
    stateDir,
    round: 1,
    baseRef: "HEAD~1",
    codexRunner: () => ({ durationMs: 5, parsed: { verdict: "CLEAN", summary: "Single slice clean.", findings: [] } }),
  });
  assert.equal(sliceAudit, EXIT_OK);

  // Unborn HEAD repository handles staged + untracked files without failing
  initGitRepo(unbornRoot);
  fs.mkdirSync(path.join(unbornRoot, "src"), { recursive: true });
  fs.writeFileSync(path.join(unbornRoot, "src", "staged.js"), makeLines(7, "export const s_"));
  assert.equal(spawnSync("git", ["add", "src/staged.js"], { cwd: unbornRoot }).status, 0);
  fs.writeFileSync(path.join(unbornRoot, "src", "untracked.js"), makeLines(5, "export const u_"));
  const unbornStats = measureRepoDiffBudget(
    { name: "unborn", absCwd: unbornRoot },
    null,
    { warnProdLines: 10, maxProdLines: 20, excludePatterns: [] }
  );
  assert.equal(unbornStats.available, true);
  assert.equal(unbornStats.prodLines, 12);
  assert.equal(unbornStats.band, "WARN");
});
