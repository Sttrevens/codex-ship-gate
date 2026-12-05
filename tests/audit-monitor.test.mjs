import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../scripts/ship-gate.mjs";

const CLI = fileURLToPath(new URL("../scripts/ship-gate.mjs", import.meta.url));
const fake = `
const fs = require("node:fs"), path = require("node:path"), {spawn} = require("node:child_process");
const root = process.env.QA_AUDIT_ROOT, mode = process.env.QA_AUDIT_MODE;
const out = process.argv[process.argv.indexOf("-o") + 1];
const wait = ms => new Promise(r => setTimeout(r, ms));
const r1 = {verdict:"ISSUES_FOUND",summary:"Check sample",findings:[{id:"F1",severity:"P1",category:"correctness",file:"app.js",line:1,claim:"Check sample return",repro_hint:"Inspect app.js"}]};
const r2 = {summary:"Verified the observation",reopened_ids:[],disputed_rejections:[],new_regressions:[]};
(async () => {
  if (!process.argv.includes("--output-schema") || !process.argv.includes("read-only") || !process.argv.includes("--ephemeral")) throw Error("missing audit flags");
  let prompt = ""; for await (const chunk of process.stdin) prompt += chunk;
  if (!prompt.trim()) throw Error("missing audit prompt");
  console.error("model: fixture-native"); console.error("reasoning effort: ultra");
  if (mode === "quiet") {
    while (!fs.existsSync(path.join(root, "resume"))) {
      console.error(new Date().toISOString()+" WARN codex_otel::storage heartbeat");
      console.log("heartbeat"); await wait(25);
    }
    for (let i = 0; i < 12; i++) { console.error("heartbeat"); await wait(45); }
    fs.writeFileSync(out,JSON.stringify(r1)); return;
  }
  if (mode === "active") {
    for (let i = 0; i < 6; i++) {
      console.error("exec"); console.error("/bin/sh -c 'read "+i+"' in /fixture");
      await wait(70); console.error(" succeeded in 70ms:"); await wait(70);
    }
    fs.writeFileSync(out,JSON.stringify(r2));
    console.error("native tail after writing report"); return;
  }
  if (mode === "missing") return;
  fs.writeFileSync(out,JSON.stringify(r2));
  if (mode === "open-pipe" || mode === "stubborn") {
    const detached = mode === "open-pipe";
    const sub = spawn(process.execPath, ["-e", "process.on('SIGTERM',()=>{});setTimeout(()=>{},15000)"], {
      stdio:["ignore","inherit","inherit"], detached
    });
    fs.writeFileSync(path.join(root, "pids"), JSON.stringify([process.pid,sub.pid])); sub.unref();
    if (detached) return;
    process.on("SIGTERM",()=>{});
    setInterval(()=>{console.error("exec");console.error("/bin/sh -c pwd in /fixture");console.error(" succeeded in 0ms:");},40);
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
`;

test("audit defaults, explicit deadlines and warning-only configuration", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "audit-config-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const p = path.join(root, ".ship-gate.json");
  function config(settings) {
    fs.writeFileSync(p, JSON.stringify({ repos: [{ name: "sample" }], ...settings }));
    return loadConfig({ configPath: p });
  }
  const defaults = config({});
  assert.equal(defaults.codexTimeoutMs, 3600000);
  assert.equal(defaults.codexIdleWarningMs, 600000);
  assert.equal(config({ codexIdleWarningMs: 250 }).contractHash, defaults.contractHash);
  assert.equal(config({ codexTimeoutMs: 2100000 }).codexTimeoutMs, 2100000);
  assert.notEqual(config({ codexTimeoutMs: 900000 }).contractHash, defaults.contractHash);
  assert.throws(() => config({ codexIdleWarningMs: -1 }), /positive integer/);
});

test("real audit CLI warns live, resets on work, and preserves the previous round on interruption", { timeout: 24000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "audit-process-"));
  const repo = path.join(root, "repo"), bin = path.join(root, "bin"), state = path.join(root, "state");
  fs.mkdirSync(repo); fs.mkdirSync(bin);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  if (process.platform === "win32") {
    // Node resolves the fake command's 'exec' argument as this local script.
    fs.copyFileSync(process.execPath, path.join(bin, "codex.exe"));
    fs.writeFileSync(path.join(repo, "exec"), fake);
  } else {
    fs.writeFileSync(path.join(bin, "codex"), "#!/usr/bin/env node\n" + fake, { mode: 0o755 });
  }
  function git(...args) { assert.equal(spawnSync("git", args, { cwd: repo }).status, 0); }
  git("init", "-q"); git("config", "user.email", "audit@example.com"); git("config", "user.name", "test");
  fs.writeFileSync(path.join(repo, "app.js"), "export const answer = 42;");
  fs.writeFileSync(path.join(repo, ".ship-gate.json"), JSON.stringify({
    codexTimeoutMs: 1650, codexIdleWarningMs: 240,
    repos: [{ name: "sample", staticChecks: [{ cmd: "node --version" }] }]
  }));
  git("add", "-A"); git("commit", "-q", "-m", "sample");

  function run(args, mode, onErrorText) {
    const child = spawn(process.execPath, [CLI, ...args, "--repo", "sample", "--state-dir", state], {
      cwd: repo, env: { ...process.env, PATH: bin + path.delimiter + process.env.PATH,
        QA_AUDIT_ROOT: root, QA_AUDIT_MODE: mode ?? "" },
      stdio: ["ignore", "pipe", "pipe"]
    });
    let stdout = "", stderr = "";
    child.stdout.setEncoding("utf8").on("data", part => { stdout += part; });
    child.stderr.setEncoding("utf8").on("data", part => { stderr += part; onErrorText?.(stderr); });
    return new Promise((resolve, reject) => {
      child.on("error", reject);
      child.on("close", code => resolve({ code, stdout, stderr }));
    });
  }
  assert.equal((await run(["static"])).code, 0);
  const r1 = await run(["audit", "--round", "1"], "quiet", text => {
    if (text.includes("CODEX_IDLE_WARNING")) fs.writeFileSync(path.join(root, "resume"), "");
  });
  assert.equal(r1.code, 1, r1.stderr);
  assert.match(r1.stdout, /NEEDS_ADJUDICATION/);
  assert.equal(r1.stderr.match(/CODEX_IDLE_WARNING/g)?.length, 1);
  assert.match(r1.stderr, /model: fixture-native\s+reasoning effort: ultra/);
  const receipt = path.join(state, "receipt.json");
  const auditDir = path.dirname(JSON.parse(fs.readFileSync(receipt)).auditsByRepo.sample.r1.outPath);
  assert.equal((await run(["adjudicate", "--init"])).code, 0);
  const ledger = path.join(auditDir, "adjudication.json");
  const doc = JSON.parse(fs.readFileSync(ledger));
  doc.dispositions[0] = { id: "F1", status: "REJECTED", evidence: "app.js returns the expected value in this fixture." };
  fs.writeFileSync(ledger, JSON.stringify(doc));
  assert.equal((await run(["adjudicate", "--file", ledger])).code, 0);
  const round2 = ["audit", "--round", "2"];
  const success = await run(round2, "active");
  assert.equal(success.code, 0, success.stderr);
  assert.doesNotMatch(success.stderr, /CODEX_IDLE_WARNING/);
  assert.match(success.stderr, /native tail after writing report/);
  const report = path.join(auditDir, "r2.json");
  const priorReceipt = fs.readFileSync(receipt), priorReport = fs.readFileSync(report);
  for (const mode of ["missing", "stubborn", ...(process.platform === "win32" ? [] : ["open-pipe"])]) {
    try {
      const start = Date.now();
      const result = await run(round2, mode);
      assert.equal(result.code, 1, result.stderr);
      assert.match(result.stderr, mode === "missing" ? /did not write a result/ : /CODEX_TIMEOUT/);
      assert.ok(Date.now() - start < 6000, "a pipe or signal-resistant process held the monitor open");
      assert.deepEqual(fs.readFileSync(receipt), priorReceipt);
      assert.deepEqual(fs.readFileSync(report), priorReport);
      assert.ok(!fs.readdirSync(auditDir).some(name => name.startsWith(".codex-")));
      if (mode === "stubborn") {
        const pids = JSON.parse(fs.readFileSync(path.join(root, "pids")));
        await delay(50);
        for (const pid of pids) assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
      }
    } finally {
      // An explicitly detached fixture owns a separate session. Release only
      // these known, short-lived test processes after checking the gate's result.
      if (fs.existsSync(path.join(root, "pids"))) {
        for (const pid of JSON.parse(fs.readFileSync(path.join(root, "pids")))) {
          try { process.kill(pid, "SIGKILL"); } catch (error) { if (error.code !== "ESRCH") throw error; }
        }
        fs.unlinkSync(path.join(root, "pids"));
      }
    }
  }
});
