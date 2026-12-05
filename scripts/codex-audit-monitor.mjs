// The parent keeps its synchronous CLI/API contract. This process can forward
// the native transcript while observing time and owning the review process group.
import { spawn, spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { setTimeout as delay } from "node:timers/promises";
import { StringDecoder } from "node:string_decoder";
import { stripVTControlCharacters } from "node:util";

const [limit, idle, parentPid, ...args] = process.argv.slice(2);
const timeoutMs = Number(limit);
const idleMs = Number(idle);
const windows = process.platform === "win32";
const start = performance.now();
const child = spawn("codex", args, { stdio: ["inherit", "pipe", "pipe"], detached: !windows, windowsHide: true });
let lastActivity = start;
let warned = false;
let failure;
let cleanup;

function observe(stream, destination) {
  // Codex's human renderer interleaves telemetry with audit milestones. Keep
  // the original bytes (including model/effort headers) and inspect a bounded
  // prefix of each line without retaining prompts, command results or reports.
  const decoder = new StringDecoder("utf8");
  let prefix = "";
  let section = "";
  let commands = 0;
  let lastMessage = "";
  function line(raw) {
    const value = stripVTControlCharacters(raw).trim();
    if (!value || /^(?:\d{4}-\d\d-\d\d[T ]|warn(?:ing)?\b|error\b|debug\b|info\b|trace\b|telemetry\b|metrics\b|mcp(?: startup)?:|reconnecting\b|retrying\b|heartbeat\b|keep[ -]?alive\b)/i.test(value)) return;
    if (["exec", "codex", "thinking"].includes(value)) { section = value; return; }
    const prev = section;
    section = "";
    let progress = false;
    if (prev === "exec" && /(?:\s+in\s+\S|^(?:\/\S+\/|[A-Za-z]:\\).*?(?:sh|cmd|powershell)(?:\.exe)?\s)/i.test(value)) {
      commands++;
      progress = true;
    } else if (commands > 0 && /^(?:succeeded|exited \d+) in \d+(?:\.\d+)?(?:ms|s):$/i.test(value)) {
      commands--;
      progress = true;
    } else if ((prev === "codex" || prev === "thinking") && value !== lastMessage) {
      lastMessage = value;
      progress = true;
    } else if (/^tool [\w.-]+\.[\w.-]+\(/.test(value) && value !== lastMessage) {
      lastMessage = value;
      progress = true;
    }
    if (progress && !failure) {
      lastActivity = performance.now();
      if (warned) { warned = false; clearTimeout(alarm); watch(); }
    }
  }
  stream.on("data", chunk => {
    const parts = decoder.write(chunk).split("\n");
    for (let i = 0; i < parts.length; i++) {
      prefix += parts[i].slice(0, 4096 - prefix.length);
      if (i !== parts.length - 1) { line(prefix); prefix = ""; }
    }
  });
  stream.pipe(destination, { end: false });
}

function signalGroup(signal) {
  try { process.kill(-child.pid, signal); return true; }
  catch (error) { if (error.code === "ESRCH") return false; throw error; }
}

async function finishGroup() {
  if (!child.pid) return;
  if (windows) {
    if (child.exitCode === null && child.signalCode === null) {
      // Windows lacks POSIX process groups. Terminate descendants while their
      // live parent PID still identifies the tree.
      const result = spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 5000 });
      if (result.status !== 0) {
        child.kill("SIGKILL");
        console.error("[ship-gate] Could not confirm descendant cleanup with taskkill.");
      }
    }
    return;
  }
  if (!signalGroup("SIGTERM")) return;
  const graceEnd = performance.now() + 750;
  while (performance.now() < graceEnd) {
    await delay(25);
    if (!signalGroup(0)) return;
  }
  signalGroup("SIGKILL");
}

function stop(reason) {
  if (!failure) {
    failure = reason;
    console.error(`[ship-gate] ${reason}`);
  }
  cleanup ??= finishGroup();
  // An independently detached helper can retain its inherited pipe handles
  // after the CLI has exited. Its PID is no longer attributable to this run.
  // On failure release our read ends, allowing 'close' to follow the actual
  // direct child's exit. On success both streams still drain normally.
  child.stdout.destroy();
  child.stderr.destroy();
}

observe(child.stdout, process.stdout);
observe(child.stderr, process.stderr);
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => stop(`Codex audit interrupted by ${signal}`));

let alarm;
function watch() {
  const now = performance.now();
  if (now - start >= timeoutMs) return stop(`CODEX_TIMEOUT: total audit deadline of ${timeoutMs} ms reached; stopping the review process tree.`);
  if (process.ppid !== Number(parentPid)) return stop("Codex audit parent exited; stopping the review process tree.");
  if (!warned && now - lastActivity >= idleMs) {
    warned = true;
    console.error(`[ship-gate] CODEX_IDLE_WARNING: no observable audit progress for ${Math.floor(now - lastActivity)} ms. The review continues; total limit ${timeoutMs} ms.`);
  }
  // A quiet interval emits one notice. Continue checking the parent and hard
  // deadline even when the configured durations exceed Node's timer range.
  const next = Math.min(1000, timeoutMs - (now - start), warned ? Infinity : idleMs - (now - lastActivity));
  alarm = setTimeout(watch, Math.max(1, Math.ceil(next)));
}
watch();

child.once("error", error => stop(`Failed to launch codex: ${error.message}`));
child.once("exit", () => {
  // Descendants can keep the output pipes open after the CLI exits.
  if (!windows) cleanup ??= finishGroup();
});
const [code, signal] = await new Promise(resolve => child.once("close", (...result) => resolve(result)));
clearTimeout(alarm);
await cleanup;
if (failure || code !== 0) {
  if (!failure) console.error(`[ship-gate] codex exec exited with ${signal ? "signal " + signal : "status " + code}`);
  process.exitCode = 1;
}
