#!/usr/bin/env node
/**
 * codex-ship-gate deterministic runner & state machine.
 * Zero external dependencies (Node >= 20 ESM).
 *
 * Enforces:
 *   - Working-tree & contract hash binding across single- or multi-repo workspaces
 *     (changes to the audited tree or effective verification contract invalidate stale PASS receipts)
 *   - Deterministic Layer 1 static checks + protected-path isolation (working tree + base..HEAD)
 *   - Layer 2 real-runtime zero-mock smoke checks (no silent fake-pass)
 *   - Layer 3 structured-JSON adversarial `codex exec` audit (hard cap: 2 rounds,
 *     schema-validated outputs, scope-locked R2, latched exit-42 redesign circuit breaker)
 *   - Layer 4 stale-proof `seal` verification
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const EXIT_OK = 0;
export const EXIT_FAIL = 1;
export const EXIT_USAGE = 2;
export const EXIT_REDESIGN_REQUIRED = 42;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SKILL_ROOT = path.resolve(__dirname, "..");
const SCHEMA_R1 = path.join(SKILL_ROOT, "schemas", "audit-r1.schema.json");
const SCHEMA_R2 = path.join(SKILL_ROOT, "schemas", "audit-r2.schema.json");

const STATE_SENTINEL = ".ship-gate-state";
const LOCK_FILE = ".receipt.lock";
const MAX_SNAPSHOT_FILE_BYTES = 1024 * 1024; // 1 MiB
const MAX_INLINE_DIFF_BYTES = 60 * 1024; // 60 KiB
const DEFAULT_CMD_TIMEOUT_MS = 10 * 60 * 1000; // 10 min
const DEFAULT_CODEX_TIMEOUT_MS = 60 * 60 * 1000;
const DEFAULT_CODEX_IDLE_WARNING_MS = 10 * 60 * 1000;
const DEFAULT_DIFF_WARN_PROD_LINES = 400;
const DEFAULT_DIFF_MAX_PROD_LINES = 800;
const GIT_EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

const LOCKFILE_BASENAMES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lock",
  "bun.lockb",
  "cargo.lock",
  "poetry.lock",
  "pipfile.lock",
  "uv.lock",
  "go.sum",
  "gemfile.lock",
  "composer.lock",
  "podfile.lock",
  "package.resolved",
  "flake.lock",
  "mix.lock",
  "pubspec.lock",
  "gradle.lockfile",
  "packages.lock.json",
]);

const GENERATED_PATH_RE =
  /(^|\/)(vendor|third_party|__snapshots__)\/|\.(min\.(js|mjs|cjs|css)|map|snap|pb\.go|generated\.[^/]+|g\.dart|designer\.cs)$|_pb2\.py$/i;

const TEST_PATH_RE =
  /(^|\/)(test|tests|__tests__|__mocks__|spec|specs|e2e|fixtures|__fixtures__)\/|(\.|_|-)((test|spec))\.[^/]+$|(^|\/)test_[^/]+\.[^/]+$|(^|\/)conftest\.py$/i;

const DOC_PATH_RE =
  /\.(md|mdx|rst|txt|adoc)$|(^|\/)(license(\.[^/]+)?|notice|changelog(\.[^/]+)?|authors|codeowners)$/i;

const SENSITIVE_NAME_RE =
  /(^|\/)(\.env(\..*)?|id_rsa(\..*)?|id_ed25519(\..*)?|.*\.(pem|key|p12|pfx|jks)|.*(secret|credential|private[_-]?key).*)$/i;

const PLACEHOLDER_RE = /^(todo|tbd|none|n\/a|na|fixed|ok|done|yes|pass|-|\.+)$/i;

const VALID_SEVERITIES = new Set(["P0", "P1", "P2"]);
const VALID_CATEGORIES = new Set([
  "correctness",
  "security_privacy",
  "boundary_hardcoding",
  "resource_hygiene",
  "observability",
  "regression",
]);

// ---------------------------------------------------------------------------
// Utility & Filesystem Helpers
// ---------------------------------------------------------------------------

function sha256(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function sha256File(filePath) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

function isBinaryBuffer(buf) {
  const len = Math.min(buf.length, 8192);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // Ignore on filesystems without POSIX chmod
  }
}

function writeFileAtomic(filePath, content, { privateParent = false } = {}) {
  const parent = path.dirname(filePath);
  if (privateParent) {
    ensurePrivateDir(parent);
  } else {
    fs.mkdirSync(parent, { recursive: true });
  }
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  fs.writeFileSync(tmpPath, content, { mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
}

function readJsonIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function repoArtifactKey(name) {
  const slug = String(name).replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 48) || "repo";
  return `${slug}-${sha256(String(name)).slice(0, 8)}`;
}

function resolveRealIfExists(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

function isPathInsideOrEqual(parent, child) {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith(`..${path.sep}`) && rel !== ".." && !path.isAbsolute(rel));
}

/**
 * Safely resolve a repo-relative path without following any symlink in parent components.
 * Returns `{ ok: true, absPath, lstat }` or `{ ok: false, reason }`.
 */
export function resolveContainedPath(rootDir, relPath) {
  if (typeof relPath !== "string" || !relPath || path.isAbsolute(relPath)) {
    return { ok: false, reason: "invalid_relative_path" };
  }
  const rootReal = resolveRealIfExists(rootDir);
  const parts = relPath.split(/[\\/]+/).filter(Boolean);
  if (parts.length === 0 || parts.some((p) => p === "." || p === "..")) {
    return { ok: false, reason: "traversal_segment" };
  }
  let cur = rootReal;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch {
      return { ok: true, absPath: cur, lstat: null };
    }
    const isLast = i === parts.length - 1;
    if (!isLast) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        return { ok: false, reason: "symlink_or_non_dir_ancestor" };
      }
    } else {
      if (!isPathInsideOrEqual(rootReal, cur)) {
        return { ok: false, reason: "escaped_root" };
      }
      return { ok: true, absPath: cur, lstat: st };
    }
  }
  return { ok: false, reason: "empty_path" };
}

function normalizePosixRel(p) {
  return String(p || "")
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/\/+$/, "");
}

function isSensitiveRelPath(relPath) {
  return SENSITIVE_NAME_RE.test(normalizePosixRel(relPath));
}

// ---------------------------------------------------------------------------
// Git Helpers
// ---------------------------------------------------------------------------

function runGit(repoRoot, args, opts = {}) {
  return spawnSync("git", args, {
    cwd: repoRoot,
    encoding: opts.buffer ? undefined : "utf8",
    maxBuffer: 32 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export function isGitRepo(dir) {
  const r = runGit(dir, ["rev-parse", "--is-inside-work-tree"]);
  return r.status === 0 && String(r.stdout).trim() === "true";
}

function getGitTopLevel(dir) {
  const r = runGit(dir, ["rev-parse", "--show-toplevel"]);
  if (r.status !== 0) return null;
  return resolveRealIfExists(String(r.stdout).trim());
}

function getGitHead(repoRoot) {
  const r = runGit(repoRoot, ["rev-parse", "--verify", "HEAD"]);
  if (r.status !== 0) return "UNBORN";
  return String(r.stdout).trim();
}

export function resolveGitBaseCommit(repoRoot, baseRef) {
  if (!baseRef) return null;
  if (!isGitRepo(repoRoot)) {
    throw new Error(`--base "${baseRef}" requires a git repository (${repoRoot}).`);
  }
  const r = runGit(repoRoot, ["rev-parse", "--verify", `${baseRef}^{commit}`]);
  if (r.status !== 0) {
    throw new Error(`INVALID_BASE_REF: cannot resolve "${baseRef}" in ${repoRoot}: ${String(r.stderr || "").trim()}`);
  }
  return String(r.stdout).trim();
}

function getGitScope(repoAbsCwd) {
  const gitRoot = getGitTopLevel(repoAbsCwd);
  if (!gitRoot) return null;
  const rel = path.relative(gitRoot, resolveRealIfExists(repoAbsCwd));
  if (!rel || rel === ".") return { gitRoot, relSubdir: "" };
  // Preserve literal backslashes on POSIX; only convert path.sep on Windows
  const relSubdir = path.sep === "\\" ? rel.replace(/\\/g, "/") : rel;
  return { gitRoot, relSubdir: relSubdir.replace(/\/+$/, "") };
}

function isStandaloneGitRoot(dirPath) {
  // True ONLY if dirPath is its own git repository/submodule root (has .git file/dir),
  // NOT merely a subdirectory inside an enclosing parent repository (fixes R2-1 infinite recursion).
  if (!fs.existsSync(path.join(dirPath, ".git"))) return false;
  const top = getGitTopLevel(dirPath);
  return top !== null && top === resolveRealIfExists(dirPath);
}

/**
 * Parse `git status --porcelain=v1 -z -uall` accurately, handling renames/copies.
 * Returns sorted array of `{ status, path, origPath }` (paths relative to git root).
 */
export function parseGitPorcelainZ(rawBufOrStr) {
  const raw = Buffer.isBuffer(rawBufOrStr) ? rawBufOrStr.toString("utf8") : String(rawBufOrStr || "");
  if (!raw) return [];
  const tokens = raw.split("\0");
  const entries = [];
  let i = 0;
  while (i < tokens.length) {
    const rec = tokens[i];
    i++;
    if (!rec) continue;
    const status = rec.slice(0, 2);
    const filePath = rec.slice(3);
    let origPath = null;
    if (status[0] === "R" || status[0] === "C" || status[1] === "R" || status[1] === "C") {
      origPath = tokens[i] || null;
      i++;
    }
    entries.push({ status, path: filePath, origPath });
  }
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return entries;
}

export function getGitDirtyEntries(repoAbsCwd) {
  const scope = getGitScope(repoAbsCwd);
  if (!scope) {
    throw new Error(`Not a git repository: ${repoAbsCwd}`);
  }
  const args = ["status", "--porcelain=v1", "-z", "-uall"];
  if (scope.relSubdir) args.push("--", scope.relSubdir);
  const r = runGit(scope.gitRoot, args, { buffer: true });
  if (r.status !== 0) {
    throw new Error(`git status failed in ${scope.gitRoot}: ${String(r.stderr || "")}`);
  }
  return parseGitPorcelainZ(r.stdout);
}

/**
 * List files marked `assume-unchanged` (lowercase tag) or `skip-worktree` (`S`) in git index,
 * since `git status` omits working-tree edits on those paths.
 */
function getGitHiddenTrackedPaths(gitRoot, relSubdir) {
  const args = ["ls-files", "-v", "-z"];
  if (relSubdir) args.push("--", relSubdir);
  const r = runGit(gitRoot, args, { buffer: true });
  if (r.status !== 0 || !r.stdout) return [];
  const tokens = r.stdout.toString("utf8").split("\0").filter(Boolean);
  const hidden = [];
  for (const tok of tokens) {
    const tag = tok[0];
    if ((tag >= "a" && tag <= "z") || tag === "S") {
      hidden.push(tok.slice(2));
    }
  }
  hidden.sort();
  return hidden;
}

function getStagedIndexBlobMap(gitRoot, relSubdir) {
  const args = ["diff", "--cached", "--raw", "-z", "--no-abbrev"];
  if (relSubdir) args.push("--", relSubdir);
  const r = runGit(gitRoot, args, { buffer: true });
  if (r.status !== 0 || !r.stdout) return { rawBuf: Buffer.alloc(0), byPath: new Map() };
  const rawBuf = r.stdout;
  const byPath = new Map();
  const tokens = rawBuf.toString("utf8").split("\0");
  let i = 0;
  while (i < tokens.length) {
    const meta = tokens[i++];
    if (!meta || !meta.startsWith(":")) continue;
    const parts = meta.slice(1).split(" ");
    const dstMode = parts[1] || "";
    const dstSha = parts[3] || "";
    const status = parts[4] || "";
    const p1 = tokens[i++] || "";
    if (status.startsWith("R") || status.startsWith("C")) {
      const p2 = tokens[i++] || "";
      byPath.set(p2, `${dstMode}:${dstSha}:${status}`);
    } else if (p1) {
      byPath.set(p1, `${dstMode}:${dstSha}:${status}`);
    }
  }
  return { rawBuf, byPath };
}

/**
 * Compute deterministic working-tree fingerprint for a repo (or repo subdir).
 * Covers: HEAD SHA, staged index delta, every dirty/untracked file (resolved against git root),
 * recursive dirty submodule hashes, and assume-unchanged/skip-worktree tracked files.
 */
export function computeRepoTreeHash(repoAbsCwd) {
  const scope = getGitScope(repoAbsCwd);
  if (!scope) {
    // Non-git fallback: hash files skipping ONLY `.git` and `node_modules`
    // (never blindly skip hand-authored files/dirs named `build`/`dist`/`target`).
    const root = resolveRealIfExists(repoAbsCwd);
    const h = crypto.createHash("sha256");
    h.update("NON_GIT_REPO\n");
    const skipDirs = new Set([".git", "node_modules"]);
    const files = [];
    function walk(rel) {
      const abs = rel ? path.join(root, rel) : root;
      let names;
      try {
        names = fs.readdirSync(abs).sort();
      } catch {
        return;
      }
      for (const name of names) {
        const childRel = rel ? `${rel}/${name}` : name;
        const childAbs = path.join(root, childRel);
        let st;
        try {
          st = fs.lstatSync(childAbs);
        } catch {
          continue;
        }
        if (st.isDirectory()) {
          if (skipDirs.has(name)) continue;
          walk(childRel);
        } else {
          files.push({ rel: childRel, abs: childAbs, st });
        }
      }
    }
    walk("");
    for (const f of files) {
      if (f.st.isSymbolicLink()) {
        h.update(`L\0${f.rel}\0${fs.readlinkSync(f.abs)}\0`);
      } else if (f.st.isFile()) {
        h.update(`F\0${f.rel}\0${f.st.mode & 0o777}\0${sha256File(f.abs)}\0`);
      }
    }
    return { git: false, head: "NON_GIT", dirtyCount: files.length, treeHash: h.digest("hex") };
  }

  const { gitRoot, relSubdir } = scope;
  const head = getGitHead(gitRoot);
  const entries = getGitDirtyEntries(repoAbsCwd);
  const staged = getStagedIndexBlobMap(gitRoot, relSubdir);
  const hiddenPaths = getGitHiddenTrackedPaths(gitRoot, relSubdir);

  const h = crypto.createHash("sha256");
  h.update(`HEAD\0${head}\0SUBDIR\0${relSubdir}\0`);
  if (staged.rawBuf.length > 0) {
    h.update("STAGED\0");
    h.update(staged.rawBuf);
    h.update("\0");
  }

  const hashedPaths = new Set();

  function hashGitRelPath(relPath, statusTag, origPath = "") {
    h.update(`ENTRY\0${statusTag}\0${relPath}\0${origPath}\0`);
    const resolved = resolveContainedPath(gitRoot, relPath);
    if (!resolved.ok) {
      h.update(`ESCAPED\0${resolved.reason}\0`);
      return;
    }
    const { absPath, lstat: st } = resolved;
    if (!st) {
      h.update("MISSING\0");
    } else if (st.isSymbolicLink()) {
      h.update(`SYMLINK\0${fs.readlinkSync(absPath)}\0`);
    } else if (st.isFile()) {
      h.update(`FILE\0${st.mode & 0o777}\0${st.size}\0${sha256File(absPath)}\0`);
    } else if (st.isDirectory()) {
      // Recurse ONLY into genuine nested git repositories / submodules (never ordinary subdirs)
      if (isStandaloneGitRoot(absPath)) {
        const sub = computeRepoTreeHash(absPath);
        h.update(`SUBMODULE\0${sub.head}\0${sub.treeHash}\0`);
      } else {
        h.update("DIR\0");
      }
    }
  }

  for (const e of entries) {
    hashedPaths.add(e.path);
    hashGitRelPath(e.path, e.status, e.origPath || "");
  }

  for (const hp of hiddenPaths) {
    if (hashedPaths.has(hp)) continue;
    hashGitRelPath(hp, "HIDDEN", "");
  }

  return {
    git: true,
    head,
    dirtyCount: entries.length,
    treeHash: h.digest("hex"),
  };
}

export function computeWorkspaceHashes(config) {
  const repos = {};
  const ordered = [...config.repos].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const h = crypto.createHash("sha256");
  h.update(`CONTRACT\0${config.contractHash}\0`);
  for (const repo of ordered) {
    const info = computeRepoTreeHash(repo.absCwd);
    repos[repo.name] = info;
    h.update(`${repo.name}\0${info.treeHash}\0`);
  }
  return {
    workspaceTreeHash: h.digest("hex"),
    contractHash: config.contractHash,
    repos,
  };
}

/**
 * Check protected paths in BOTH working tree (staged/unstaged/untracked) AND `baseCommit..HEAD` if baseRef is given.
 */
export function checkProtectedPaths(repo, baseRef = null) {
  const declared = repo.protectedPaths || [];
  if (declared.length === 0) {
    return { ok: true, violations: [], checked: 0 };
  }
  const scope = getGitScope(repo.absCwd);
  if (!scope) {
    return {
      ok: false,
      violations: [`protectedPaths declared but ${repo.absCwd} is not a git repository`],
      checked: declared.length,
    };
  }
  const scopedPaths = [];
  for (const p of declared) {
    if (typeof p !== "string" || !p.trim() || path.isAbsolute(p)) {
      return {
        ok: false,
        violations: [`Invalid protectedPath (must be relative non-empty string): ${JSON.stringify(p)}`],
        checked: declared.length,
      };
    }
    const rel = path.relative(repo.absCwd, path.resolve(repo.absCwd, p));
    if (rel === ".." || rel.startsWith(`..${path.sep}`)) {
      return {
        ok: false,
        violations: [`protectedPath escapes repo root: ${p}`],
        checked: declared.length,
      };
    }
    const gitRel = normalizePosixRel(path.relative(scope.gitRoot, path.resolve(repo.absCwd, p)));
    scopedPaths.push(gitRel || ".");
  }

  const violations = [];
  const r = runGit(scope.gitRoot, ["status", "--porcelain=v1", "-z", "-uall", "--", ...scopedPaths], { buffer: true });
  if (r.status !== 0) {
    return {
      ok: false,
      violations: [`git status failed on protectedPaths: ${String(r.stderr || "").trim()}`],
      checked: declared.length,
    };
  }
  for (const d of parseGitPorcelainZ(r.stdout)) {
    violations.push(`${d.status} ${d.path}`);
  }

  if (baseRef) {
    let baseCommit;
    try {
      baseCommit = resolveGitBaseCommit(repo.absCwd, baseRef);
    } catch (err) {
      return { ok: false, violations: [err.message], checked: declared.length };
    }
    const diffRes = runGit(
      scope.gitRoot,
      ["diff", "--name-status", "-z", `${baseCommit}..HEAD`, "--", ...scopedPaths],
      { buffer: true }
    );
    if (diffRes.status !== 0) {
      return {
        ok: false,
        violations: [`git diff failed on protectedPaths: ${String(diffRes.stderr || "").trim()}`],
        checked: declared.length,
      };
    }
    const toks = diffRes.stdout.toString("utf8").split("\0");
    for (let i = 0; i < toks.length; ) {
      const st = toks[i++];
      if (!st) continue;
      const p1 = toks[i++] || "";
      if (st.startsWith("R") || st.startsWith("C")) {
        const p2 = toks[i++] || "";
        violations.push(`COMMITTED(${st}) ${p1} -> ${p2}`);
      } else {
        violations.push(`COMMITTED(${st}) ${p1}`);
      }
    }
  }

  return {
    ok: violations.length === 0,
    violations,
    checked: declared.length,
  };
}

function repoHasChanges(repo, baseRef) {
  const scope = getGitScope(repo.absCwd);
  if (!scope) return true;
  if (getGitDirtyEntries(repo.absCwd).length > 0) return true;
  if (baseRef) {
    // Throws INVALID_BASE_REF if baseRef does not resolve — never fail open!
    const baseCommit = resolveGitBaseCommit(repo.absCwd, baseRef);
    const args = ["rev-list", "--count", `${baseCommit}..HEAD`];
    if (scope.relSubdir) args.push("--", scope.relSubdir);
    const r = runGit(scope.gitRoot, args);
    if (r.status !== 0) {
      throw new Error(`git rev-list failed for ${repo.name}: ${String(r.stderr || "").trim()}`);
    }
    return Number.parseInt(String(r.stdout).trim(), 10) > 0;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Diff Budget Accounting (Effective Production LOC, Noise-Excluded)
// ---------------------------------------------------------------------------

function globToRegExp(pattern) {
  const norm = normalizePosixRel(pattern);
  const matchBasename = !norm.includes("/");
  let re = "";
  for (let i = 0; i < norm.length; ) {
    if (norm[i] === "*" && norm[i + 1] === "*") {
      let j = i + 2;
      while (norm[j] === "*") j++;
      if (norm[j] === "/") {
        re += "(?:.+/)?";
        i = j + 1;
      } else {
        re += ".*";
        i = j;
      }
    } else if (norm[i] === "*") {
      re += "[^/]*";
      i++;
    } else if (norm[i] === "?") {
      re += "[^/]";
      i++;
    } else {
      re += norm[i].replace(/[.+^${}()|[\]\\]/g, "\\$&");
      i++;
    }
  }
  return new RegExp(matchBasename ? `(?:^|/)${re}$` : `^${re}$`, "i");
}

function compileExcludeMatchers(patterns) {
  return (patterns || []).map((p) => globToRegExp(p));
}

export function classifyDiffPath(relPath, excludePatterns = []) {
  const norm = normalizePosixRel(relPath);
  if (isSensitiveRelPath(norm)) {
    return "excluded";
  }
  const base = norm.split("/").pop()?.toLowerCase() || "";
  if (LOCKFILE_BASENAMES.has(base) || GENERATED_PATH_RE.test(norm)) {
    return "excluded";
  }
  const matchers =
    excludePatterns.length > 0 && excludePatterns[0] instanceof RegExp
      ? excludePatterns
      : compileExcludeMatchers(excludePatterns);
  for (const re of matchers) {
    if (re.test(norm)) return "excluded";
  }
  if (TEST_PATH_RE.test(norm)) return "test";
  if (DOC_PATH_RE.test(norm)) return "doc";
  return "prod";
}

/**
 * Parse `git diff --numstat -z -M` output cleanly, handling renames, spaces, and binaries.
 * Format:
 *   normal: `<added>\t<deleted>\t<path>\0`
 *   rename: `<added>\t<deleted>\t\0<oldPath>\0<newPath>\0`
 */
export function parseGitNumstatZ(rawBufOrStr) {
  const raw = Buffer.isBuffer(rawBufOrStr) ? rawBufOrStr.toString("utf8") : String(rawBufOrStr || "");
  if (!raw) return [];
  const tokens = raw.split("\0");
  const records = [];
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i++];
    if (!tok) continue;
    const t1 = tok.indexOf("\t");
    if (t1 === -1) continue;
    const t2 = tok.indexOf("\t", t1 + 1);
    if (t2 === -1) continue;
    const addedStr = tok.slice(0, t1);
    const deletedStr = tok.slice(t1 + 1, t2);
    const rest = tok.slice(t2 + 1);
    let filePath = rest;
    let origPath = null;
    if (rest === "") {
      origPath = tokens[i++] || null;
      filePath = tokens[i++] || "";
    }
    const binary = addedStr === "-" || deletedStr === "-";
    const added = binary ? 0 : Number.parseInt(addedStr, 10) || 0;
    const deleted = binary ? 0 : Number.parseInt(deletedStr, 10) || 0;
    if (filePath) {
      records.push({ path: filePath, origPath, added, deleted, binary });
    }
  }
  return records;
}

function countTextFileLines(absPath) {
  const fd = fs.openSync(absPath, "r");
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    let totalBytes = 0;
    let newlines = 0;
    let lastByte = -1;
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      if (totalBytes === 0 && isBinaryBuffer(buf.subarray(0, n))) {
        return { binary: true, lines: 0 };
      }
      totalBytes += n;
      lastByte = buf[n - 1];
      for (let i = 0; i < n; i++) {
        if (buf[i] === 0x0a) newlines++;
      }
    }
    if (totalBytes === 0) return { binary: false, lines: 0 };
    return { binary: false, lines: lastByte === 0x0a ? newlines : newlines + 1 };
  } finally {
    fs.closeSync(fd);
  }
}

export function measureRepoDiffBudget(repo, baseCommit, diffBudget) {
  const budget = diffBudget || {
    warnProdLines: DEFAULT_DIFF_WARN_PROD_LINES,
    maxProdLines: DEFAULT_DIFF_MAX_PROD_LINES,
    excludePatterns: [],
  };
  const scope = getGitScope(repo.absCwd);
  if (!scope) {
    return {
      available: false,
      prodLines: 0,
      prodFiles: 0,
      testLines: 0,
      testFiles: 0,
      docLines: 0,
      docFiles: 0,
      excludedFiles: 0,
      topProdFiles: [],
      band: "OK",
      warnProdLines: budget.warnProdLines,
      maxProdLines: budget.maxProdLines,
    };
  }

  const { gitRoot, relSubdir } = scope;
  const excludeMatchers = compileExcludeMatchers(budget.excludePatterns);
  const head = getGitHead(gitRoot);
  const compareRef = baseCommit || (head === "UNBORN" ? GIT_EMPTY_TREE_SHA : "HEAD");

  const diffArgs = ["diff", "--numstat", "-z", "-M", compareRef];
  if (relSubdir) diffArgs.push("--", relSubdir);
  const diffRes = runGit(gitRoot, diffArgs, { buffer: true });
  if (diffRes.status !== 0) {
    throw new Error(`git diff --numstat failed in ${gitRoot}: ${String(diffRes.stderr || "").trim()}`);
  }

  const perFile = new Map();
  const toDisplayRel = (gitRel) =>
    relSubdir && gitRel.startsWith(`${relSubdir}/`) ? gitRel.slice(relSubdir.length + 1) : gitRel;

  for (const rec of parseGitNumstatZ(diffRes.stdout)) {
    const displayRel = toDisplayRel(rec.path);
    const category = rec.binary ? "excluded" : classifyDiffPath(displayRel, excludeMatchers);
    perFile.set(displayRel, {
      path: displayRel,
      category,
      added: rec.added,
      deleted: rec.deleted,
      lines: rec.added + rec.deleted,
      binary: rec.binary,
    });
  }

  for (const entry of getGitDirtyEntries(repo.absCwd)) {
    if (entry.status !== "??") continue;
    const displayRel = toDisplayRel(entry.path);
    if (perFile.has(displayRel)) continue;
    const resolved = resolveContainedPath(gitRoot, entry.path);
    if (!resolved.ok || !resolved.lstat || !resolved.lstat.isFile()) {
      perFile.set(displayRel, {
        path: displayRel,
        category: "excluded",
        added: 0,
        deleted: 0,
        lines: 0,
        binary: true,
      });
      continue;
    }
    const baseCategory = classifyDiffPath(displayRel, excludeMatchers);
    if (baseCategory === "excluded") {
      perFile.set(displayRel, {
        path: displayRel,
        category: "excluded",
        added: 0,
        deleted: 0,
        lines: 0,
        binary: false,
      });
      continue;
    }
    const counted = countTextFileLines(resolved.absPath);
    const category = counted.binary ? "excluded" : baseCategory;
    perFile.set(displayRel, {
      path: displayRel,
      category,
      added: counted.lines,
      deleted: 0,
      lines: counted.lines,
      binary: counted.binary,
    });
  }

  let prodLines = 0;
  let prodFiles = 0;
  let testLines = 0;
  let testFiles = 0;
  let docLines = 0;
  let docFiles = 0;
  let excludedFiles = 0;
  const prodList = [];

  for (const item of perFile.values()) {
    if (item.category === "prod") {
      prodLines += item.lines;
      prodFiles++;
      prodList.push(item);
    } else if (item.category === "test") {
      testLines += item.lines;
      testFiles++;
    } else if (item.category === "doc") {
      docLines += item.lines;
      docFiles++;
    } else {
      excludedFiles++;
    }
  }

  prodList.sort((a, b) => b.lines - a.lines || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const band =
    prodLines > budget.maxProdLines ? "BLOCK" : prodLines > budget.warnProdLines ? "WARN" : "OK";

  return {
    available: true,
    prodLines,
    prodFiles,
    testLines,
    testFiles,
    docLines,
    docFiles,
    excludedFiles,
    topProdFiles: prodList.slice(0, 12).map((f) => ({
      path: isSensitiveRelPath(f.path) ? "[redacted sensitive path]" : f.path,
      added: f.added,
      deleted: f.deleted,
      lines: f.lines,
    })),
    band,
    warnProdLines: budget.warnProdLines,
    maxProdLines: budget.maxProdLines,
  };
}

function normalizeDiffBudget(rawDiffBudget) {
  if (rawDiffBudget === undefined || rawDiffBudget === null) {
    return {
      warnProdLines: DEFAULT_DIFF_WARN_PROD_LINES,
      maxProdLines: DEFAULT_DIFF_MAX_PROD_LINES,
      excludePatterns: [],
    };
  }
  if (typeof rawDiffBudget !== "object" || Array.isArray(rawDiffBudget)) {
    throw new Error("Invalid diffBudget: expected an object.");
  }
  const warnRaw = rawDiffBudget.warnProdLines ?? DEFAULT_DIFF_WARN_PROD_LINES;
  const warnProdLines = Number(warnRaw);
  if (!Number.isSafeInteger(warnProdLines) || warnProdLines <= 0) {
    throw new Error("Invalid diffBudget.warnProdLines: expected a positive integer.");
  }
  const maxDefault = Math.max(DEFAULT_DIFF_MAX_PROD_LINES, warnProdLines);
  const maxRaw = rawDiffBudget.maxProdLines ?? maxDefault;
  const maxProdLines = Number(maxRaw);
  if (!Number.isSafeInteger(maxProdLines) || maxProdLines <= 0) {
    throw new Error("Invalid diffBudget.maxProdLines: expected a positive integer.");
  }
  if (maxProdLines < warnProdLines) {
    throw new Error(
      `Invalid diffBudget: maxProdLines (${maxProdLines}) must be >= warnProdLines (${warnProdLines}).`
    );
  }
  let excludePatterns = [];
  if (rawDiffBudget.excludePatterns !== undefined) {
    if (!Array.isArray(rawDiffBudget.excludePatterns)) {
      throw new Error("Invalid diffBudget.excludePatterns: expected an array of glob strings.");
    }
    excludePatterns = rawDiffBudget.excludePatterns.map((p, idx) => {
      if (typeof p !== "string" || !p.trim()) {
        throw new Error(`Invalid diffBudget.excludePatterns[${idx}]: expected a non-empty string.`);
      }
      return normalizePosixRel(p.trim());
    });
  }
  return { warnProdLines, maxProdLines, excludePatterns };
}

function validateExplanationReason(raw, flagName) {
  const trimmed = String(raw || "").trim();
  if (trimmed.length < 8 || PLACEHOLDER_RE.test(trimmed)) {
    return { ok: false, error: `[ship-gate] ${flagName} must be a concrete explanation (>= 8 chars, non-placeholder).` };
  }
  return { ok: true, value: trimmed };
}

// ---------------------------------------------------------------------------
// Config Loading, Contract Hashing & Auto-Detection
// ---------------------------------------------------------------------------

function computeContractHash(normalizedConfig) {
  const db = normalizedConfig.diffBudget || {
    warnProdLines: DEFAULT_DIFF_WARN_PROD_LINES,
    maxProdLines: DEFAULT_DIFF_MAX_PROD_LINES,
    excludePatterns: [],
  };
  const canonical = {
    schema: normalizedConfig.schema,
    maxCodexRounds: normalizedConfig.maxCodexRounds,
    cmdTimeoutMs: normalizedConfig.cmdTimeoutMs,
    codexTimeoutMs: normalizedConfig.codexTimeoutMs,
    diffBudget: {
      maxProdLines: db.maxProdLines,
      excludePatterns: [...new Set(db.excludePatterns || [])].sort(),
    },
    repos: normalizedConfig.repos.map((r) => ({
      name: r.name,
      absCwd: r.absCwd,
      staticChecks: r.staticChecks.map((c) => ({ name: c.name, cmd: c.cmd, absCwd: c.absCwd })),
      protectedPaths: [...r.protectedPaths].sort(),
      domainInvariants: [...r.domainInvariants],
    })),
    smokeChecks: normalizedConfig.smokeChecks.map((s) => ({
      name: s.name,
      cmd: s.cmd,
      absCwd: s.absCwd,
    })),
  };
  return sha256(JSON.stringify(canonical));
}

function findConfigFile(startDir) {
  let cur = resolveRealIfExists(startDir);
  const gitTop = getGitTopLevel(cur);
  while (true) {
    const candidate = path.join(cur, ".ship-gate.json");
    if (fs.existsSync(candidate)) return candidate;
    if (gitTop && cur === gitTop) break;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

function autoDetectConfig(cwd) {
  const root = getGitTopLevel(cwd) || resolveRealIfExists(cwd);
  const name = path.basename(root) || "workspace";
  const staticChecks = [];
  const smokeChecks = [];
  let addedTypecheck = false;

  const pkgPath = path.join(root, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
      const scripts = pkg.scripts || {};
      if (scripts.typecheck) {
        staticChecks.push({ name: "typecheck", cmd: "npm run typecheck", absCwd: root });
        addedTypecheck = true;
      }
      if (scripts.test && !/no test specified/i.test(String(scripts.test))) {
        staticChecks.push({ name: "test", cmd: "npm test", absCwd: root });
      }
      if (scripts.build) {
        staticChecks.push({ name: "build", cmd: "npm run build", absCwd: root });
      }
      for (const key of ["verify:e2e", "test:e2e", "e2e", "smoke"]) {
        if (scripts[key]) {
          smokeChecks.push({ name: key, cwd: ".", absCwd: root, cmd: `npm run ${key}` });
          break;
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  // Standalone tsconfig.json support even without package.json
  if (!addedTypecheck && fs.existsSync(path.join(root, "tsconfig.json"))) {
    staticChecks.unshift({ name: "typecheck", cmd: "npx --no-install tsc --noEmit", absCwd: root });
  }

  if (fs.existsSync(path.join(root, "pyproject.toml")) || fs.existsSync(path.join(root, "pytest.ini"))) {
    staticChecks.push({ name: "pytest", cmd: "pytest", absCwd: root });
  }
  if (fs.existsSync(path.join(root, "Cargo.toml"))) {
    staticChecks.push({ name: "cargo-test", cmd: "cargo test", absCwd: root });
  }
  if (fs.existsSync(path.join(root, "go.mod"))) {
    staticChecks.push({ name: "go-test", cmd: "go test ./...", absCwd: root });
  }

  const cfg = {
    schema: "auto-detected",
    configPath: null,
    configDir: root,
    maxCodexRounds: 2,
    cmdTimeoutMs: DEFAULT_CMD_TIMEOUT_MS,
    codexTimeoutMs: DEFAULT_CODEX_TIMEOUT_MS,
    codexIdleWarningMs: DEFAULT_CODEX_IDLE_WARNING_MS,
    diffBudget: normalizeDiffBudget(null),
    repos: [
      {
        name,
        cwd: ".",
        absCwd: root,
        staticChecks,
        protectedPaths: [],
        domainInvariants: [],
      },
    ],
    smokeChecks,
  };
  cfg.contractHash = computeContractHash(cfg);
  return cfg;
}

function auditMilliseconds(value, fallback, key) {
  const milliseconds = Number(value ?? fallback);
  if (!Number.isSafeInteger(milliseconds) || milliseconds <= 0) {
    throw new Error(`Invalid ${key}: expected a positive integer number of milliseconds.`);
  }
  return milliseconds;
}

export function loadConfig({ cwd = process.cwd(), configPath = null } = {}) {
  const found = configPath ? path.resolve(configPath) : findConfigFile(cwd);
  if (!found) {
    return autoDetectConfig(cwd);
  }
  const raw = JSON.parse(fs.readFileSync(found, "utf8"));
  const configDir = path.dirname(resolveRealIfExists(found));
  const maxCodexRounds = Math.min(Math.max(Number(raw.maxCodexRounds ?? 2), 1), 2);
  const seenNames = new Set();

  const repos = (raw.repos || []).map((r, idx) => {
    const name = String(r.name || `repo-${idx + 1}`).trim();
    if (!name) throw new Error(`Invalid .ship-gate.json (${found}): repo name must be non-empty.`);
    if (seenNames.has(name)) {
      throw new Error(`Invalid .ship-gate.json (${found}): duplicate repo name "${name}".`);
    }
    seenNames.add(name);
    const absCwd = resolveRealIfExists(path.resolve(configDir, r.cwd || "."));
    return {
      name,
      cwd: r.cwd || ".",
      absCwd,
      staticChecks: (r.staticChecks || []).map((c) => ({
        name: c.name || c.cmd,
        cmd: c.cmd,
        absCwd: c.cwd ? resolveRealIfExists(path.resolve(absCwd, c.cwd)) : absCwd,
      })),
      protectedPaths: Array.isArray(r.protectedPaths) ? r.protectedPaths : [],
      domainInvariants: Array.isArray(r.domainInvariants) ? r.domainInvariants : [],
    };
  });
  if (repos.length === 0) {
    throw new Error(`Invalid .ship-gate.json (${found}): repos array must be non-empty.`);
  }
  const smokeChecks = (raw.smokeChecks || []).map((s, idx) => ({
    name: s.name || `smoke-${idx + 1}`,
    cwd: s.cwd || ".",
    absCwd: resolveRealIfExists(path.resolve(configDir, s.cwd || ".")),
    cmd: s.cmd,
    optionalLiveCmd: s.optionalLiveCmd || null,
  }));

  const cfg = {
    schema: raw.schema || "codex-ship-gate-v1",
    configPath: found,
    configDir,
    maxCodexRounds,
    cmdTimeoutMs: Number(raw.cmdTimeoutMs || DEFAULT_CMD_TIMEOUT_MS),
    codexTimeoutMs: auditMilliseconds(raw.codexTimeoutMs, DEFAULT_CODEX_TIMEOUT_MS, "codexTimeoutMs"),
    codexIdleWarningMs: auditMilliseconds(raw.codexIdleWarningMs, DEFAULT_CODEX_IDLE_WARNING_MS, "codexIdleWarningMs"),
    diffBudget: normalizeDiffBudget(raw.diffBudget),
    repos,
    smokeChecks,
  };
  cfg.contractHash = computeContractHash(cfg);
  return cfg;
}

function resolveNearestRealPath(targetPath) {
  const abs = path.resolve(targetPath);
  const missingTail = [];
  let cur = abs;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) break;
    missingTail.unshift(path.basename(cur));
    cur = parent;
  }
  const realExisting = resolveRealIfExists(cur);
  return missingTail.length > 0 ? path.join(realExisting, ...missingTail) : realExisting;
}

function assertStateDirSafe(stateDir, config) {
  const realState = resolveNearestRealPath(stateDir);
  const dirsToCheck = [config.configDir, ...config.repos.map((r) => r.absCwd)];
  for (const d of dirsToCheck) {
    const realRepo = resolveNearestRealPath(d);
    if (isPathInsideOrEqual(realState, realRepo) || isPathInsideOrEqual(realRepo, realState)) {
      throw new Error(
        `Unsafe state directory (${stateDir}): state directory must not overlap or contain workspace (${d}).`
      );
    }
  }
}

export function resolveStateDir(config, overrideDir = null) {
  let dir;
  if (overrideDir) {
    dir = path.resolve(overrideDir);
  } else {
    const cacheBase = process.env.XDG_CACHE_HOME
      ? path.resolve(process.env.XDG_CACHE_HOME)
      : path.join(os.homedir(), ".cache");
    const keySource = config.configPath ? resolveRealIfExists(config.configPath) : config.configDir;
    const workspaceId = `${repoArtifactKey(path.basename(config.configDir))}-${sha256(keySource).slice(0, 12)}`;
    dir = path.join(cacheBase, "codex-ship-gate", workspaceId);
  }
  assertStateDirSafe(dir, config);
  if (fs.existsSync(dir)) {
    const sentinel = path.join(dir, STATE_SENTINEL);
    const entries = fs.readdirSync(dir);
    if (entries.length > 0 && !fs.existsSync(sentinel)) {
      throw new Error(
        `Refusing to use non-empty state directory (${dir}) not owned by codex-ship-gate (missing ${STATE_SENTINEL}).`
      );
    }
  }
  ensurePrivateDir(dir);
  const sentinelPath = path.join(dir, STATE_SENTINEL);
  if (!fs.existsSync(sentinelPath)) {
    writeFileAtomic(sentinelPath, JSON.stringify({ ownedBy: "codex-ship-gate", createdAt: new Date().toISOString() }) + "\n", {
      privateParent: true,
    });
  }
  return dir;
}

// ---------------------------------------------------------------------------
// Locked Receipt Read-Modify-Write
// ---------------------------------------------------------------------------

function receiptPath(stateDir) {
  return path.join(stateDir, "receipt.json");
}

function emptyReceipt() {
  return {
    version: 3,
    staticByRepo: {},
    smoke: null,
    auditsByRepo: {},
  };
}

function loadReceipt(stateDir) {
  return readJsonIfExists(receiptPath(stateDir)) || emptyReceipt();
}

function sleepSync(ms) {
  const arr = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(arr, 0, 0, ms);
}

/**
 * Acquire short-lived exclusive lockfile to prevent concurrent CLI commands
 * from clobbering each other's receipt slices.
 */
function updateReceipt(stateDir, mutator) {
  ensurePrivateDir(stateDir);
  const lockPath = path.join(stateDir, LOCK_FILE);
  const deadline = Date.now() + 5000;
  let fd = null;

  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeSync(fd, `${process.pid}\n${Date.now()}\n`);
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      // Clear stale lock older than 30s
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > 30_000) {
          fs.rmSync(lockPath, { force: true });
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() > deadline) {
        throw new Error(`Timed out acquiring receipt lock: ${lockPath}`);
      }
      sleepSync(25);
    }
  }

  try {
    const receipt = loadReceipt(stateDir);
    mutator(receipt);
    receipt.updatedAt = new Date().toISOString();
    writeFileAtomic(receiptPath(stateDir), JSON.stringify(receipt, null, 2) + "\n", { privateParent: true });
    return receipt;
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    try {
      fs.rmSync(lockPath, { force: true });
    } catch {
      // ignore
    }
  }
}

// ---------------------------------------------------------------------------
// Command Execution Helper
// ---------------------------------------------------------------------------

function runShellCommand(cmd, cwd, timeoutMs = DEFAULT_CMD_TIMEOUT_MS) {
  const start = Date.now();
  const res = spawnSync(cmd, {
    cwd,
    shell: true,
    stdio: "inherit",
    env: process.env,
    timeout: timeoutMs,
  });
  const durationMs = Date.now() - start;
  const timedOut = Boolean(res.error && res.error.code === "ETIMEDOUT");
  const exitCode = res.status !== null ? res.status : 1;
  return {
    ok: exitCode === 0 && !res.error && !res.signal,
    exitCode,
    signal: res.signal || null,
    timedOut,
    error: res.error ? res.error.message : null,
    durationMs,
  };
}

// ---------------------------------------------------------------------------
// Gate 1: Static
// ---------------------------------------------------------------------------

export function cmdStatic({ config, stateDir, repoFilter = null, baseRef = null }) {
  const targets = repoFilter ? config.repos.filter((r) => r.name === repoFilter) : config.repos;
  if (targets.length === 0) {
    console.error(`[ship-gate] Unknown repo: ${repoFilter}`);
    return EXIT_USAGE;
  }

  let allOk = true;

  for (const repo of targets) {
    console.log(`\n=== [Gate 1 · Static] Repo: ${repo.name} (${repo.absCwd}) ===`);
    const baseCommit = baseRef ? resolveGitBaseCommit(repo.absCwd, baseRef) : null;
    const pre = computeRepoTreeHash(repo.absCwd);
    const prot = checkProtectedPaths(repo, baseRef);
    const results = [];
    let repoOk = prot.ok;

    if (!prot.ok) {
      console.error(`[FAIL] protectedPaths violation in ${repo.name}:`);
      for (const v of prot.violations) console.error(`  - ${v}`);
    } else if (prot.checked > 0) {
      console.log(`[PASS] protectedPaths (${prot.checked} paths clean)`);
    }

    if (repo.staticChecks.length === 0) {
      console.warn(`[WARN] No staticChecks configured or auto-detected for ${repo.name}.`);
    }

    for (const check of repo.staticChecks) {
      console.log(`\n-> Running [${check.name}]: ${check.cmd}`);
      const r = runShellCommand(check.cmd, check.absCwd, config.cmdTimeoutMs);
      results.push({ name: check.name, cmd: check.cmd, ...r });
      if (r.ok) {
        console.log(`[PASS] ${check.name} (${(r.durationMs / 1000).toFixed(2)}s)`);
      } else {
        console.error(
          `[FAIL] ${check.name} exited ${r.exitCode}${r.timedOut ? " (TIMED OUT)" : r.signal ? ` (signal ${r.signal})` : ""}`
        );
        repoOk = false;
      }
    }

    const post = computeRepoTreeHash(repo.absCwd);
    let mutatedDuringGate = false;
    if (pre.treeHash !== post.treeHash) {
      mutatedDuringGate = true;
      repoOk = false;
      console.error(
        `[FAIL] TREE_MUTATED_DURING_GATE in ${repo.name}: working tree changed while static checks ran (${pre.treeHash.slice(0, 12)} -> ${post.treeHash.slice(0, 12)}). Re-run static on a stable tree.`
      );
    }

    updateReceipt(stateDir, (receipt) => {
      receipt.staticByRepo[repo.name] = {
        passed: repoOk,
        repoTreeHash: post.treeHash,
        contractHash: config.contractHash,
        baseCommit,
        head: post.head,
        mutatedDuringGate,
        protectedPaths: prot,
        checks: results,
        timestamp: new Date().toISOString(),
      };
    });

    if (!repoOk) allOk = false;
  }

  console.log(`\n[Gate 1 · Static] Overall: ${allOk ? "PASS" : "FAIL"}`);
  return allOk ? EXIT_OK : EXIT_FAIL;
}

// ---------------------------------------------------------------------------
// Gate 2: Real-Runtime Zero-Mock Smoke
// ---------------------------------------------------------------------------

export function cmdSmoke({ config, stateDir, overrideCmd = null, skipReason = null }) {
  const pre = computeWorkspaceHashes(config);

  if (skipReason) {
    if (config.smokeChecks && config.smokeChecks.length > 0) {
      console.error(
        "[FAIL] CANNOT_SKIP_CONFIGURED_SMOKE: smokeChecks are configured in .ship-gate.json / package.json. Run them instead of skipping."
      );
      return EXIT_FAIL;
    }
    const trimmed = String(skipReason).trim();
    if (trimmed.length < 8) {
      console.error("[ship-gate] --skip-smoke-reason must be a concrete explanation (>= 8 chars).");
      return EXIT_USAGE;
    }
    updateReceipt(stateDir, (receipt) => {
      receipt.smoke = {
        passed: true,
        skipped: true,
        skipReason: trimmed,
        workspaceTreeHash: pre.workspaceTreeHash,
        contractHash: config.contractHash,
        repoHashes: Object.fromEntries(Object.entries(pre.repos).map(([k, v]) => [k, v.treeHash])),
        checks: [],
        timestamp: new Date().toISOString(),
      };
    });
    console.log(`[Gate 2 · Smoke] SKIPPED (recorded for transparency in seal): ${trimmed}`);
    return EXIT_OK;
  }

  if (overrideCmd && config.smokeChecks && config.smokeChecks.length > 0) {
    console.error(
      "[FAIL] CANNOT_OVERRIDE_CONFIGURED_SMOKE: smokeChecks are configured in .ship-gate.json / package.json. Update the contract instead of bypassing via --cmd."
    );
    return EXIT_FAIL;
  }

  const checks = overrideCmd
    ? [{ name: "cli-override-smoke", absCwd: config.configDir, cmd: overrideCmd }]
    : config.smokeChecks;

  if (!checks || checks.length === 0) {
    console.error(
      "[FAIL] NO_SMOKE_CHECK_CONFIGURED: No smokeChecks found in .ship-gate.json or package.json.\n" +
        "  Run with --cmd '<real-entry-smoke-command>' or add smokeChecks to .ship-gate.json.\n" +
        "  For pure library/doc repos with no runtime entry, pass --skip-smoke-reason '<reason>'."
    );
    return EXIT_FAIL;
  }

  console.log(`\n=== [Gate 2 · Real-Runtime Smoke] ===`);
  const results = [];
  let allOk = true;

  for (const check of checks) {
    console.log(`\n-> Running [${check.name}]: ${check.cmd} (cwd: ${check.absCwd})`);
    const r = runShellCommand(check.cmd, check.absCwd, config.cmdTimeoutMs);
    results.push({ name: check.name, cmd: check.cmd, ...r });
    if (r.ok) {
      console.log(`[PASS] ${check.name} (${(r.durationMs / 1000).toFixed(2)}s)`);
    } else {
      console.error(
        `[FAIL] ${check.name} exited ${r.exitCode}${r.timedOut ? " (TIMED OUT)" : r.signal ? ` (signal ${r.signal})` : ""}`
      );
      allOk = false;
    }
  }

  const post = computeWorkspaceHashes(config);
  let mutatedDuringGate = false;
  if (pre.workspaceTreeHash !== post.workspaceTreeHash) {
    mutatedDuringGate = true;
    allOk = false;
    console.error(
      `[FAIL] TREE_MUTATED_DURING_GATE: working tree changed while smoke checks ran (${pre.workspaceTreeHash.slice(0, 12)} -> ${post.workspaceTreeHash.slice(0, 12)}). Ensure smoke scripts clean up or write outside tracked roots.`
    );
  }

  updateReceipt(stateDir, (receipt) => {
    receipt.smoke = {
      passed: allOk,
      skipped: false,
      skipReason: null,
      mutatedDuringGate,
      workspaceTreeHash: post.workspaceTreeHash,
      contractHash: config.contractHash,
      repoHashes: Object.fromEntries(Object.entries(post.repos).map(([k, v]) => [k, v.treeHash])),
      checks: results,
      timestamp: new Date().toISOString(),
    };
  });

  console.log(`\n[Gate 2 · Smoke] Overall: ${allOk ? "PASS" : "FAIL"}`);
  return allOk ? EXIT_OK : EXIT_FAIL;
}

// ---------------------------------------------------------------------------
// R1 Snapshot & True R1->R2 Worktree Delta (Zero Repo Git Mutation)
// ---------------------------------------------------------------------------

function snapshotDirtyFiles(repo, stateDir, runId) {
  const snapDir = path.join(stateDir, "snapshots", repoArtifactKey(repo.name), runId);
  ensurePrivateDir(snapDir);

  const scope = getGitScope(repo.absCwd);
  if (!scope) {
    return { git: false, head: "NON_GIT", gitRoot: null, relSubdir: "", manifest: {}, indexBlobs: {} };
  }

  const { gitRoot, relSubdir } = scope;
  const head = getGitHead(gitRoot);
  const entries = getGitDirtyEntries(repo.absCwd);
  const staged = getStagedIndexBlobMap(gitRoot, relSubdir);
  const manifest = {};

  for (const e of entries) {
    const resolved = resolveContainedPath(gitRoot, e.path);
    if (!resolved.ok) {
      manifest[e.path] = { kind: "blocked", status: e.status, reason: resolved.reason, sha256: null, mode: null, snapPath: null };
      continue;
    }
    const { absPath, lstat: st } = resolved;
    if (!st) {
      manifest[e.path] = { kind: "missing", status: e.status, sha256: null, mode: null, snapPath: null };
      continue;
    }
    if (st.isSymbolicLink()) {
      manifest[e.path] = {
        kind: "symlink",
        status: e.status,
        target: fs.readlinkSync(absPath),
        mode: st.mode & 0o777,
        snapPath: null,
      };
      continue;
    }
    if (!st.isFile()) {
      manifest[e.path] = { kind: "other", status: e.status, sha256: null, mode: st.mode & 0o777, snapPath: null };
      continue;
    }
    const fileHash = sha256File(absPath);
    const mode = st.mode & 0o777;
    const sensitive = isSensitiveRelPath(e.path);
    let binary = false;
    if (!sensitive && st.size <= MAX_SNAPSHOT_FILE_BYTES) {
      const fd = fs.openSync(absPath, "r");
      try {
        const probe = Buffer.alloc(Math.min(st.size, 8192));
        fs.readSync(fd, probe, 0, probe.length, 0);
        binary = isBinaryBuffer(probe);
      } finally {
        fs.closeSync(fd);
      }
    }
    if (sensitive || binary || st.size > MAX_SNAPSHOT_FILE_BYTES) {
      manifest[e.path] = {
        kind: "file-omitted",
        status: e.status,
        sha256: fileHash,
        mode,
        reason: sensitive ? "sensitive" : binary ? "binary" : "large",
        snapPath: null,
      };
      continue;
    }
    const snapFile = path.join(snapDir, `${sha256(e.path).slice(0, 16)}-${path.basename(e.path)}`);
    writeFileAtomic(snapFile, fs.readFileSync(absPath), { privateParent: true });
    manifest[e.path] = { kind: "file", status: e.status, sha256: fileHash, mode, snapPath: snapFile };
  }

  return {
    git: true,
    head,
    gitRoot,
    relSubdir,
    manifest,
    indexBlobs: Object.fromEntries(staged.byPath.entries()),
  };
}

function getCommittedChangedPathsBetween(gitRoot, relSubdir, fromHead, toHead) {
  if (!fromHead || fromHead === "UNBORN" || fromHead === toHead) return [];
  const args = ["diff", "--name-only", "-z", fromHead, toHead];
  if (relSubdir) args.push("--", relSubdir);
  const r = runGit(gitRoot, args, { buffer: true });
  if (r.status !== 0 || !r.stdout) return [];
  return r.stdout.toString("utf8").split("\0").filter(Boolean);
}

function countUnifiedDiffChangedLines(diffPiece) {
  let count = 0;
  for (const line of String(diffPiece || "").split("\n")) {
    if ((line.startsWith("+") && !line.startsWith("+++")) || (line.startsWith("-") && !line.startsWith("---"))) {
      count++;
    }
  }
  return count;
}

/**
 * Compute true R1-worktree -> R2-worktree delta regardless of whether HEAD advanced.
 * Never bypasses sensitive-file redaction or symlink containment.
 */
export function computeR1ToR2Delta(repo, r1Snapshot, diffBudget = null) {
  const scope = getGitScope(repo.absCwd);
  if (!scope || !r1Snapshot?.git) {
    return { changedFiles: null, prodChangedLines: 0, diffText: "(non-git workspace; inspect modified files directly)" };
  }

  const { gitRoot, relSubdir } = scope;
  const excludeMatchers = compileExcludeMatchers(diffBudget?.excludePatterns || []);
  const currentHead = getGitHead(gitRoot);
  const currentEntries = getGitDirtyEntries(repo.absCwd);
  const currentStaged = getStagedIndexBlobMap(gitRoot, relSubdir);
  const committedPaths = getCommittedChangedPathsBetween(gitRoot, relSubdir, r1Snapshot.head, currentHead);

  const allPaths = new Set([
    ...Object.keys(r1Snapshot.manifest || {}),
    ...currentEntries.map((e) => e.path),
    ...committedPaths,
    ...Object.keys(r1Snapshot.indexBlobs || {}),
    ...currentStaged.byPath.keys(),
  ]);

  const changedFiles = [];
  const chunks = [];
  let totalBytes = 0;
  let prodChangedLines = 0;
  const tmpDiffDir = fs.mkdtempSync(path.join(os.tmpdir(), "ship-gate-diff-"));

  try {
    for (const relPath of [...allPaths].sort()) {
      const prev = r1Snapshot.manifest?.[relPath] || null;
      const prevIndex = r1Snapshot.indexBlobs?.[relPath] || null;
      const curIndex = currentStaged.byPath.get(relPath) || null;
      const resolved = resolveContainedPath(gitRoot, relPath);

      if (!resolved.ok) {
        changedFiles.push(relPath);
        chunks.push(`--- ${relPath}: [blocked: ${resolved.reason}; refused to read outside repo]`);
        continue;
      }

      const { absPath, lstat: st } = resolved;
      let curKind = "missing";
      let curHash = null;
      let curMode = null;
      let curSymlinkTarget = null;
      if (st) {
        if (st.isSymbolicLink()) {
          curKind = "symlink";
          curSymlinkTarget = fs.readlinkSync(absPath);
          curMode = st.mode & 0o777;
        } else if (st.isFile()) {
          curKind = "file";
          curHash = sha256File(absPath);
          curMode = st.mode & 0o777;
        } else {
          curKind = "other";
          curMode = st.mode & 0o777;
        }
      }

      // Determine R1 baseline content/hash (either from R1 snapshot if dirty at R1, or from R1 HEAD commit)
      let prevExists = false;
      let prevHash = null;
      let prevMode = null;
      let prevSnapPath = null;
      let prevSymlinkTarget = null;

      if (prev) {
        prevExists = prev.kind !== "missing";
        prevHash = prev.sha256 || null;
        prevMode = prev.mode ?? null;
        prevSnapPath = prev.snapPath || null;
        prevSymlinkTarget = prev.target || null;
      } else if (r1Snapshot.head && r1Snapshot.head !== "UNBORN") {
        // Was clean at R1 -> baseline is exact blob in r1Snapshot.head
        const ls = runGit(gitRoot, ["ls-tree", "-z", r1Snapshot.head, "--", relPath], { buffer: true });
        if (ls.status === 0 && ls.stdout && ls.stdout.length > 0) {
          const line = ls.stdout.toString("utf8").split("\0")[0];
          const [meta] = line.split("\t");
          const [gitMode, objType] = meta.split(" ");
          prevExists = true;
          prevMode = Number.parseInt(gitMode, 8) & 0o777;
          const cat = runGit(gitRoot, ["show", `${r1Snapshot.head}:${relPath}`], { buffer: true });
          if (cat.status === 0 && cat.stdout) {
            if (gitMode === "120000") {
              prevSymlinkTarget = cat.stdout.toString("utf8");
            } else if (objType === "blob") {
              prevHash = sha256(cat.stdout);
              if (!isSensitiveRelPath(relPath) && !isBinaryBuffer(cat.stdout) && cat.stdout.length <= MAX_SNAPSHOT_FILE_BYTES) {
                prevSnapPath = path.join(tmpDiffDir, `${sha256(relPath).slice(0, 16)}-${path.basename(relPath)}`);
                fs.writeFileSync(prevSnapPath, cat.stdout, { mode: 0o600 });
              }
            }
          }
        }
      }

      const contentSame =
        prevExists === (curKind !== "missing") &&
        prevHash === curHash &&
        prevSymlinkTarget === curSymlinkTarget;
      const modeSame = prevMode === null || curMode === null ? prevExists === (curKind !== "missing") : prevMode === curMode;
      const indexSame = prevIndex === curIndex;

      if (contentSame && modeSame && indexSame) {
        continue; // Unchanged between R1 and R2!
      }

      // Report path relative to repo.absCwd when repo is a subdir, else git-root relative
      const displayRel = relSubdir && relPath.startsWith(`${relSubdir}/`) ? relPath.slice(relSubdir.length + 1) : relPath;
      changedFiles.push(displayRel);

      if (isSensitiveRelPath(relPath)) {
        chunks.push(`--- ${displayRel}: [diff omitted: sensitive file changed since R1]`);
        continue;
      }

      if (contentSame) {
        const notes = [];
        if (!modeSame) notes.push(`mode ${prevMode?.toString(8) || "?"} -> ${curMode?.toString(8) || "?"}`);
        if (!indexSame) notes.push(`staged/commit metadata changed`);
        chunks.push(`--- ${displayRel}: [${notes.join("; ")}]`);
        continue;
      }

      let piece = "";
      if (curKind === "file" && st && st.size <= MAX_SNAPSHOT_FILE_BYTES) {
        const fd = fs.openSync(absPath, "r");
        let curBin = false;
        try {
          const probe = Buffer.alloc(Math.min(st.size, 8192));
          fs.readSync(fd, probe, 0, probe.length, 0);
          curBin = isBinaryBuffer(probe);
        } finally {
          fs.closeSync(fd);
        }
        if (curBin) {
          piece = `--- ${displayRel}: [binary file changed since R1]`;
        } else {
          const left = prevSnapPath && fs.existsSync(prevSnapPath) ? prevSnapPath : "/dev/null";
          const d = runGit(gitRoot, ["diff", "--no-index", "--no-color", "--", left, absPath]);
          piece = String(d.stdout || "")
            .replaceAll(left, left === "/dev/null" ? "/dev/null" : `r1/${displayRel}`)
            .replaceAll(absPath, `r2/${displayRel}`);
        }
      } else if (curKind === "missing" && prevSnapPath && fs.existsSync(prevSnapPath)) {
        const d = runGit(gitRoot, ["diff", "--no-index", "--no-color", "--", prevSnapPath, "/dev/null"]);
        piece = String(d.stdout || "").replaceAll(prevSnapPath, `r1/${displayRel}`);
      } else {
        piece = `--- ${displayRel}: [changed since R1 (${prevExists ? "present" : "absent"} -> ${curKind})]`;
      }

      if (piece && !piece.startsWith("--- ") && classifyDiffPath(displayRel, excludeMatchers) === "prod") {
        prodChangedLines += countUnifiedDiffChangedLines(piece);
      }

      const pieceBytes = Buffer.byteLength(piece, "utf8");
      if (totalBytes + pieceBytes <= MAX_INLINE_DIFF_BYTES) {
        chunks.push(piece);
        totalBytes += pieceBytes;
      } else {
        chunks.push(`--- ${displayRel}: [diff truncated; read file in repo directly]`);
      }
    }
  } finally {
    fs.rmSync(tmpDiffDir, { recursive: true, force: true });
  }

  return {
    changedFiles,
    prodChangedLines,
    diffText: chunks.join("\n").trim() || "(no file content delta since Round 1)",
  };
}

// ---------------------------------------------------------------------------
// Strict Runtime Validation of Codex Structured Outputs
// ---------------------------------------------------------------------------

function checkAllowedKeys(obj, allowed, label, errors) {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      errors.push(`${label} contains unexpected property "${k}" (additionalProperties: false).`);
    }
  }
}

const R1_ROOT_KEYS = new Set(["verdict", "summary", "findings"]);
const R1_FINDING_KEYS = new Set(["id", "severity", "category", "file", "line", "claim", "repro_hint"]);
const R2_ROOT_KEYS = new Set(["summary", "reopened_ids", "disputed_rejections", "new_regressions"]);
const R2_REOPENED_KEYS = new Set(["id", "file", "line", "reason", "repro_hint"]);
const R2_DISPUTED_KEYS = new Set(["id", "file", "line", "reason"]);

export function validateRound1Output(parsed) {
  const errors = [];
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, errors: ["Round 1 output must be a JSON object."] };
  }
  checkAllowedKeys(parsed, R1_ROOT_KEYS, "Round 1 root", errors);
  if (parsed.verdict !== "CLEAN" && parsed.verdict !== "ISSUES_FOUND") {
    errors.push(`Invalid verdict: ${JSON.stringify(parsed.verdict)}`);
  }
  if (typeof parsed.summary !== "string") {
    errors.push("Missing string 'summary'.");
  }
  if (!Array.isArray(parsed.findings)) {
    errors.push("Missing array 'findings'.");
    return { ok: false, errors };
  }
  const seenIds = new Set();
  for (let i = 0; i < parsed.findings.length; i++) {
    const f = parsed.findings[i];
    if (!f || typeof f !== "object" || Array.isArray(f)) {
      errors.push(`findings[${i}] must be an object.`);
      continue;
    }
    checkAllowedKeys(f, R1_FINDING_KEYS, `findings[${i}]`, errors);
    if (typeof f.id !== "string" || !f.id.trim()) {
      errors.push(`findings[${i}] missing non-empty string 'id'.`);
    } else if (seenIds.has(f.id)) {
      errors.push(`Duplicate Round 1 finding ID: ${f.id}`);
    } else {
      seenIds.add(f.id);
    }
    if (!VALID_SEVERITIES.has(f.severity)) errors.push(`findings[${i}] invalid severity: ${f.severity}`);
    if (!VALID_CATEGORIES.has(f.category)) errors.push(`findings[${i}] invalid category: ${f.category}`);
    if (typeof f.file !== "string" || !f.file.trim()) errors.push(`findings[${i}] missing string 'file'.`);
    if (!Number.isInteger(f.line) || f.line < 0) errors.push(`findings[${i}] invalid integer 'line'.`);
    if (typeof f.claim !== "string" || !f.claim.trim()) errors.push(`findings[${i}] missing string 'claim'.`);
    if (typeof f.repro_hint !== "string") errors.push(`findings[${i}] missing string 'repro_hint'.`);
  }
  return { ok: errors.length === 0, errors };
}

export function validateRound2Output(parsed, { fixedIds, rejectedBlockingIds, changedFiles }) {
  const errors = [];
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, errors: ["Round 2 output must be a JSON object."] };
  }
  checkAllowedKeys(parsed, R2_ROOT_KEYS, "Round 2 root", errors);
  if (typeof parsed.summary !== "string") errors.push("Missing string 'summary'.");
  if (!Array.isArray(parsed.reopened_ids)) errors.push("Missing array 'reopened_ids'.");
  if (!Array.isArray(parsed.disputed_rejections)) errors.push("Missing array 'disputed_rejections'.");
  if (!Array.isArray(parsed.new_regressions)) errors.push("Missing array 'new_regressions'.");
  if (errors.length > 0) return { ok: false, errors };

  const enforceFileScope = Array.isArray(changedFiles);
  const changedSet = enforceFileScope ? new Set(changedFiles.map(normalizePosixRel)) : null;

  for (let i = 0; i < parsed.reopened_ids.length; i++) {
    const r = parsed.reopened_ids[i];
    if (!r || typeof r !== "object" || Array.isArray(r)) {
      errors.push(`reopened_ids[${i}] must be an object.`);
      continue;
    }
    checkAllowedKeys(r, R2_REOPENED_KEYS, `reopened_ids[${i}]`, errors);
    if (typeof r.id !== "string" || !fixedIds.has(r.id)) {
      errors.push(`reopened_ids[${i}]: id "${r.id}" is not a Round 1 FIXED finding.`);
    }
    if (typeof r.file !== "string" || !Number.isInteger(r.line) || typeof r.reason !== "string" || typeof r.repro_hint !== "string") {
      errors.push(`reopened_ids[${i}] missing required string/integer fields.`);
    }
  }

  for (let i = 0; i < parsed.disputed_rejections.length; i++) {
    const d = parsed.disputed_rejections[i];
    if (!d || typeof d !== "object" || Array.isArray(d)) {
      errors.push(`disputed_rejections[${i}] must be an object.`);
      continue;
    }
    checkAllowedKeys(d, R2_DISPUTED_KEYS, `disputed_rejections[${i}]`, errors);
    if (typeof d.id !== "string" || !rejectedBlockingIds.has(d.id)) {
      errors.push(`disputed_rejections[${i}]: id "${d.id}" is not a Round 1 REJECTED P0/P1 finding.`);
    }
    if (typeof d.file !== "string" || !Number.isInteger(d.line) || typeof d.reason !== "string") {
      errors.push(`disputed_rejections[${i}] missing required string/integer fields.`);
    }
  }

  const inScopeRegressions = [];
  const outOfScopeRegressions = [];
  for (let i = 0; i < parsed.new_regressions.length; i++) {
    const g = parsed.new_regressions[i];
    if (!g || typeof g !== "object" || Array.isArray(g)) {
      errors.push(`new_regressions[${i}] must be an object.`);
      continue;
    }
    checkAllowedKeys(g, R1_FINDING_KEYS, `new_regressions[${i}]`, errors);
    if (
      typeof g.id !== "string" ||
      !VALID_SEVERITIES.has(g.severity) ||
      !VALID_CATEGORIES.has(g.category) ||
      typeof g.file !== "string" ||
      !Number.isInteger(g.line) ||
      typeof g.claim !== "string" ||
      typeof g.repro_hint !== "string"
    ) {
      errors.push(`new_regressions[${i}] failed schema validation.`);
      continue;
    }
    const normFile = normalizePosixRel(g.file);
    if (!enforceFileScope || changedSet.has(normFile)) {
      inScopeRegressions.push(g);
    } else {
      outOfScopeRegressions.push(g);
    }
  }

  return { ok: errors.length === 0, errors, inScopeRegressions, outOfScopeRegressions };
}

// ---------------------------------------------------------------------------
// Gate 3: Adversarial Codex Audit (Round 1 & Scope-Locked Round 2)
// ---------------------------------------------------------------------------

function buildRound1Prompt(repo, baseCommit, diffStats = null) {
  const scopeDesc = baseCommit
    ? `Audit all changes from immutable commit \`${baseCommit}\` through the current working tree (including staged, unstaged, and untracked files).`
    : `Audit the current uncommitted diff (staged, unstaged, and untracked files in \`git status\`).`;

  let diffSummaryBlock = "";
  if (diffStats?.available) {
    const lines = [
      ``,
      `Effective Diff Scope Summary (noise/lockfiles/binaries excluded):`,
      `- Production code: ${diffStats.prodLines} changed lines across ${diffStats.prodFiles} file(s) (budget: warn>${diffStats.warnProdLines}, max>${diffStats.maxProdLines})`,
      `- Tests: ${diffStats.testLines} lines (${diffStats.testFiles} file(s)) | Docs: ${diffStats.docLines} lines (${diffStats.docFiles} file(s)) | Excluded noise/binary: ${diffStats.excludedFiles} file(s)`,
    ];
    if (diffStats.topProdFiles.length > 0) {
      lines.push(`- Largest production file deltas (prioritize invariants here first):`);
      for (const f of diffStats.topProdFiles) {
        lines.push(`  - ${f.path} (+${f.added}/-${f.deleted})`);
      }
    }
    diffSummaryBlock = lines.join("\n");
  }

  const invariantsBlock =
    repo.domainInvariants && repo.domainInvariants.length > 0
      ? `\nProject-specific domain invariants (treat violations as P0/P1):\n${repo.domainInvariants.map((x, i) => `${i + 1}. ${x}`).join("\n")}\n`
      : "";

  return [
    `You are an independent adversarial code auditor operating in a read-only sandbox on repository "${repo.name}".`,
    scopeDesc,
    `Deterministic scripts already enforce formatting and protectedPaths isolation for both the working tree and base..HEAD.`,
    diffSummaryBlock,
    ``,
    `Focus strictly on high-signal defects:`,
    `1. **Correctness & Edge Cases**: Broken control flow, wrong argument order, unhandled error paths, stale caches, race conditions, silent error swallowing.`,
    `2. **Implicit Hardcoding / Generalization Failures**: Specific examples, IDs, or case branches hardcoded where behavior should be driven by declared schema/capabilities/metadata (apply the "swap Example A for Example B" test).`,
    `3. **Security, Privacy & Boundary Leaks**: Path/symlink traversal, credential or private-data persistence/leakage, unsafe execution, missing bounds/validation.`,
    `4. **Resource & Lifecycle Hygiene**: Leaked processes, file handles, listeners, or uncleaned teardown paths.`,
    `5. **Observability & Vacuous Tests**: Silent catch blocks hiding failure cause, or tests/smoke checks that pass vacuously without proving the real invariant.`,
    invariantsBlock,
    `Severity & Threat-Model Calibration:`,
    `- **P0**: Exploitable security/data-loss/crash/broken primary flow under realistic execution.`,
    `- **P1**: Concrete functional bug, real boundary violation, true hardcoding against declared invariants, or vacuous verification.`,
    `- **P2**: Low-risk improvement or minor edge case (non-blocking).`,
    `- **Non-Goals (do NOT inflate to P0/P1)**: Do not treat single-user local dev tools as hostile multi-tenant kernels (e.g., microsecond POSIX TOCTOU against an active same-UID attacker, or mathematically undecidable properties of arbitrary external commands).`,
    ``,
    `Assign unique stable IDs (F1, F2, ...) to every finding. Only report findings backed by concrete file:line evidence verified in the repository.`,
    `Return ONLY valid JSON matching the provided output schema.`,
  ].join("\n");
}

function buildRound2Prompt(repo, r1Result, adjudication, delta) {
  const invariantsBlock =
    repo.domainInvariants && repo.domainInvariants.length > 0
      ? `\nProject-specific domain invariants:\n${repo.domainInvariants.map((x, i) => `${i + 1}. ${x}`).join("\n")}\n`
      : "";

  const changedList = Array.isArray(delta.changedFiles)
    ? delta.changedFiles.length > 0
      ? delta.changedFiles.map((f) => `- ${f}`).join("\n")
      : "(none)"
    : "(non-git workspace — inspect files referenced by Round 1 fixes)";

  return [
    `You are performing a SCOPE-LOCKED Round 2 verification audit on repository "${repo.name}".`,
    ``,
    `STRICT SCOPE LOCK — you may ONLY report items in three categories:`,
    `1. \`reopened_ids\`: Round 1 finding IDs marked FIXED that are STILL reproducible or only partially closed under realistic execution. Must use exact Round 1 FIXED IDs.`,
    `2. \`disputed_rejections\`: Round 1 P0/P1 finding IDs marked REJECTED whose stated counter-evidence is factually incorrect. Must use exact Round 1 REJECTED P0/P1 IDs.`,
    `3. \`new_regressions\`: Concrete defects NEWLY introduced by the Round 1 -> Round 2 fix diff below. \`file\` MUST be one of the files changed between Round 1 and Round 2.`,
    ``,
    `FORBIDDEN: Do NOT expand scope to unrelated pre-existing code or inflate theoretical same-UID microsecond TOCTOU / non-goal edge cases into blocking findings.`,
    invariantsBlock,
    `=== ROUND 1 FINDINGS (JSON) ===`,
    JSON.stringify(r1Result.findings, null, 2),
    ``,
    `=== AUTHOR ADJUDICATION LEDGER (JSON) ===`,
    JSON.stringify(adjudication.dispositions, null, 2),
    ``,
    `=== FILES CHANGED BETWEEN ROUND 1 AND ROUND 2 ===`,
    changedList,
    ``,
    `=== ROUND 1 -> ROUND 2 FIX DIFF ===`,
    delta.diffText,
    ``,
    `Verify each FIXED item and each REJECTED claim against the actual files in the repository, and inspect the R1->R2 diff for regressions.`,
    `Return ONLY valid JSON matching the provided output schema.`,
  ].join("\n");
}

function invokeCodexAudit({ repoRoot, schemaPath, outPath, prompt, model = null, timeoutMs = DEFAULT_CODEX_TIMEOUT_MS, idleWarningMs = DEFAULT_CODEX_IDLE_WARNING_MS, codexRunner = null }) {
  ensurePrivateDir(path.dirname(outPath));
  if (codexRunner) {
    return codexRunner({ repoRoot, schemaPath, outPath, prompt, model, timeoutMs, idleWarningMs });
  }
  const attempt = fs.mkdtempSync(path.join(path.dirname(outPath), ".codex-"));
  const output = path.join(attempt, "response.json");
  const args = ["exec", "--ephemeral", "-C", repoRoot, "-s", "read-only", "--output-schema", schemaPath, "-o", output];
  if (!isGitRepo(repoRoot)) args.push("--skip-git-repo-check");
  if (model) args.push("-m", model);
  args.push("-");
  try {
    const start = Date.now();
    const res = spawnSync(process.execPath, [
      path.join(__dirname, "codex-audit-monitor.mjs"), String(timeoutMs), String(idleWarningMs), String(process.pid), ...args,
    ], { input: prompt, stdio: ["pipe", "inherit", "inherit"] });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error("Codex audit did not complete successfully");
    if (!fs.existsSync(output)) throw new Error("codex exec did not write a result for this attempt");
    const raw = fs.readFileSync(output, "utf8");
    return { parsed: JSON.parse(raw), raw, durationMs: Date.now() - start };
  } finally {
    fs.rmSync(attempt, { recursive: true, force: true });
  }
}

function isRepoLatchedForRedesign(auditRec) {
  return (
    auditRec?.adjudication?.status === "REDESIGN_REQUIRED" ||
    auditRec?.r2?.status === "REDESIGN_REQUIRED"
  );
}

export function cmdAudit({
  config,
  stateDir,
  round,
  repoFilter = null,
  baseRef = null,
  model = null,
  force = false,
  allowLargeDiff = null,
  codexRunner = null,
}) {
  const roundNum = Number(round);
  if (!Number.isInteger(roundNum) || roundNum < 1) {
    console.error("[ship-gate] --round must be 1 or 2.");
    return EXIT_USAGE;
  }
  if (roundNum > 2) {
    console.error(
      "[BLOCKED] MAX_ROUNDS_EXCEEDED: Hard cap is 2 adversarial rounds.\n" +
        "  Do NOT patch in circles — escalate the surviving P0/P1 findings and propose a targeted redesign."
    );
    return EXIT_REDESIGN_REQUIRED;
  }

  let validatedLargeDiffReason = null;
  if (allowLargeDiff !== null && allowLargeDiff !== undefined) {
    const chk = validateExplanationReason(allowLargeDiff, "--allow-large-diff");
    if (!chk.ok) {
      console.error(chk.error);
      return EXIT_USAGE;
    }
    validatedLargeDiffReason = chk.value;
  }

  let targets;
  if (repoFilter) {
    targets = config.repos.filter((r) => r.name === repoFilter);
    if (targets.length === 0) {
      console.error(`[ship-gate] Unknown repo: ${repoFilter}`);
      return EXIT_USAGE;
    }
  } else {
    targets = config.repos.filter((r) => repoHasChanges(r, baseRef));
  }

  if (targets.length === 0) {
    console.log("[Gate 3 · Audit] No repos have changes to audit.");
    return EXIT_OK;
  }

  let finalExit = EXIT_OK;

  for (const repo of targets) {
    const receipt = loadReceipt(stateDir);
    const existingAudit = receipt.auditsByRepo[repo.name];

    // Latch enforcement: once REDESIGN_REQUIRED is triggered, neither R1 nor R2 may silently clear it
    if (isRepoLatchedForRedesign(existingAudit)) {
      console.error(
        `[CIRCUIT BREAKER · EXIT ${EXIT_REDESIGN_REQUIRED}] Repo "${repo.name}" is latched in REDESIGN_REQUIRED.\n` +
          `  STOP PATCHING. Present the redesign proposal to the user, then run 'ship-gate reset' only after redesigning.`
      );
      return EXIT_REDESIGN_REQUIRED;
    }

    const baseCommit = baseRef ? resolveGitBaseCommit(repo.absCwd, baseRef) : null;
    const preHashInfo = computeRepoTreeHash(repo.absCwd);
    const staticRec = receipt.staticByRepo[repo.name];
    if (
      !force &&
      (!staticRec ||
        !staticRec.passed ||
        staticRec.repoTreeHash !== preHashInfo.treeHash ||
        staticRec.contractHash !== config.contractHash)
    ) {
      console.error(
        `[BLOCKED] Gate 1 (static) has not passed on current tree/contract for repo "${repo.name}". Run 'ship-gate static --repo ${repo.name}' first.`
      );
      return EXIT_FAIL;
    }

    if (roundNum === 1) {
      console.log(`\n=== [Gate 3 · Audit Round 1] Repo: ${repo.name} ===`);
      const diffStats = measureRepoDiffBudget(repo, baseCommit, config.diffBudget);
      let recordedLargeDiffReason = null;
      if (diffStats.available) {
        console.log(
          `[Diff Budget · ${repo.name}] prod: ${diffStats.prodLines} lines (${diffStats.prodFiles} files) | test: ${diffStats.testLines} (${diffStats.testFiles}) | doc: ${diffStats.docLines} (${diffStats.docFiles}) | excluded: ${diffStats.excludedFiles} [budget: warn>${diffStats.warnProdLines}, max>${diffStats.maxProdLines}]`
        );
        if (diffStats.band === "WARN") {
          console.warn(
            `[WARN] LARGE_DIFF in "${repo.name}": ${diffStats.prodLines} effective production lines (recommended <= ${diffStats.warnProdLines}).\n` +
              `  Oversized diffs dilute review recall and increase Round 2 churn/exit-42 risk. Consider splitting unrelated changes into separate commits audited with --base <ref>.`
          );
        } else if (diffStats.band === "BLOCK") {
          if (!validatedLargeDiffReason) {
            console.error(
              `[BLOCKED] DIFF_TOO_LARGE in "${repo.name}": ${diffStats.prodLines} effective production lines exceeds maxProdLines (${diffStats.maxProdLines}).`
            );
            if (diffStats.topProdFiles.length > 0) {
              console.error("  Largest changed production files:");
              for (const f of diffStats.topProdFiles.slice(0, 8)) {
                console.error(`    - ${f.path} (+${f.added}/-${f.deleted}, ${f.lines} lines)`);
              }
            }
            console.error(
              `  Why: large multi-concern diffs reduce defect recall, lengthen audits, and amplify Round 2 exit-42 redesign trips.\n` +
                `  Next step:\n` +
                `    1. Split into smaller cohesive commits / subsystem slices (<= ${diffStats.warnProdLines} prod lines) and audit each with --base <ref>, OR\n` +
                `    2. If genuinely indivisible (e.g. a single cohesive new module), re-run with:\n` +
                `       ship-gate audit --round 1 --repo ${repo.name} --allow-large-diff "<concrete reason>"`
            );
            return EXIT_FAIL;
          }
          recordedLargeDiffReason = validatedLargeDiffReason;
          console.log(
            `[NOTICE] Large diff override recorded for transparency in seal (${diffStats.prodLines} prod lines > ${diffStats.maxProdLines}): ${recordedLargeDiffReason}`
          );
        }
      } else {
        console.log(`[Diff Budget · ${repo.name}] (non-git workspace; diff budget unavailable)`);
      }

      const runId = crypto.randomBytes(6).toString("hex");
      const auditDir = path.join(stateDir, "audits", repoArtifactKey(repo.name), runId);
      const snapRunDir = path.join(stateDir, "snapshots", repoArtifactKey(repo.name), runId);
      ensurePrivateDir(auditDir);
      const outPath = path.join(auditDir, "r1.json");
      const prompt = buildRound1Prompt(repo, baseCommit, diffStats);
      const cleanupOrphanRun = () => {
        fs.rmSync(auditDir, { recursive: true, force: true });
        fs.rmSync(snapRunDir, { recursive: true, force: true });
      };

      let snapshot;
      let raw;
      let parsed;
      let durationMs;
      try {
        snapshot = snapshotDirtyFiles(repo, stateDir, runId);
        const res = invokeCodexAudit({
          repoRoot: repo.absCwd,
          schemaPath: SCHEMA_R1,
          outPath,
          prompt,
          model,
          timeoutMs: config.codexTimeoutMs,
          idleWarningMs: config.codexIdleWarningMs,
          codexRunner,
        });
        raw = res.raw;
        parsed = res.parsed;
        durationMs = res.durationMs;
      } catch (err) {
        cleanupOrphanRun();
        throw err;
      }

      const postHashInfo = computeRepoTreeHash(repo.absCwd);
      if (preHashInfo.treeHash !== postHashInfo.treeHash) {
        cleanupOrphanRun();
        console.error(
          `[FAIL] TREE_MUTATED_DURING_GATE in "${repo.name}" during Round 1 audit (${preHashInfo.treeHash.slice(0, 12)} -> ${postHashInfo.treeHash.slice(0, 12)}).`
        );
        return EXIT_FAIL;
      }

      const valid = validateRound1Output(parsed);
      if (!valid.ok) {
        cleanupOrphanRun();
        console.error(`[FAIL] INVALID_R1_OUTPUT for "${repo.name}":`);
        for (const e of valid.errors) console.error(`  - ${e}`);
        return EXIT_FAIL;
      }

      const findings = parsed.findings;
      const blocking = findings.filter((f) => f.severity === "P0" || f.severity === "P1");
      const p0Count = findings.filter((f) => f.severity === "P0").length;
      const p1Count = findings.filter((f) => f.severity === "P1").length;
      const p2Count = findings.filter((f) => f.severity === "P2").length;
      const status = blocking.length === 0 ? "CLEAN" : "NEEDS_ADJUDICATION";

      let latchTripped = false;
      updateReceipt(stateDir, (r) => {
        if (isRepoLatchedForRedesign(r.auditsByRepo[repo.name])) {
          latchTripped = true;
          return;
        }
        if (raw !== undefined) writeFileAtomic(outPath, raw);
        r.auditsByRepo[repo.name] = {
          runId,
          contractHash: config.contractHash,
          baseRef: baseRef || null,
          baseCommit,
          r1: {
            status,
            repoTreeHash: postHashInfo.treeHash,
            head: postHashInfo.head,
            durationMs,
            counts: { p0: p0Count, p1: p1Count, p2: p2Count },
            outPath,
            summary: parsed.summary,
            findings,
            diffBudget: {
              available: diffStats.available,
              prodLines: diffStats.prodLines,
              prodFiles: diffStats.prodFiles,
              testLines: diffStats.testLines,
              docLines: diffStats.docLines,
              excludedFiles: diffStats.excludedFiles,
              band: diffStats.band,
              warnProdLines: diffStats.warnProdLines,
              maxProdLines: diffStats.maxProdLines,
              allowLargeDiffReason: recordedLargeDiffReason,
            },
            snapshot,
            timestamp: new Date().toISOString(),
          },
          adjudication: null,
          r2: null,
        };
      });
      if (latchTripped) {
        cleanupOrphanRun();
        console.error(`[CIRCUIT BREAKER · EXIT ${EXIT_REDESIGN_REQUIRED}] Repo "${repo.name}" became latched concurrently.`);
        return EXIT_REDESIGN_REQUIRED;
      }

      console.log(
        `[Round 1 · ${repo.name}] ${status} (P0:${p0Count} P1:${p1Count} P2:${p2Count}, ${(durationMs / 1000).toFixed(1)}s)`
      );
      if (parsed.summary) console.log(`  Summary: ${parsed.summary}`);
      for (const f of findings) {
        console.log(`  - [${f.severity}] ${f.id} (${f.category}) ${f.file}:${f.line} — ${f.claim}`);
      }
      if (status === "NEEDS_ADJUDICATION") {
        console.log(
          `\n  Next step: fix valid P0/P1 with repro tests, then run:\n` +
            `    ship-gate adjudicate --repo ${repo.name} --init\n` +
            `    (fill dispositions, then run 'ship-gate adjudicate --repo ${repo.name} --file <path>')`
        );
        if (finalExit === EXIT_OK) finalExit = EXIT_FAIL;
      }
    } else {
      // Round 2 (Scope-Locked)
      const rec = existingAudit;
      if (!rec || !rec.r1) {
        console.error(`[BLOCKED] Cannot run Round 2 for "${repo.name}": no Round 1 audit exists.`);
        return EXIT_FAIL;
      }
      if (rec.contractHash !== config.contractHash) {
        console.error(`[BLOCKED] Contract changed since Round 1 for "${repo.name}". Re-run Round 1.`);
        return EXIT_FAIL;
      }
      if (rec.r1.status === "CLEAN") {
        console.log(`[Round 2 · ${repo.name}] Skipped: Round 1 was already CLEAN.`);
        continue;
      }
      if (!rec.adjudication || rec.adjudication.runId !== rec.runId) {
        console.error(
          `[BLOCKED] Cannot run Round 2 for "${repo.name}": missing valid adjudication for Round 1 (${rec.runId}). Run 'ship-gate adjudicate --repo ${repo.name} --init' first.`
        );
        return EXIT_FAIL;
      }

      const hasFixed = rec.adjudication.dispositions.some((d) => d.status === "FIXED");
      if (hasFixed && preHashInfo.treeHash === rec.r1.repoTreeHash) {
        console.error(
          `[BLOCKED] Adjudication for "${repo.name}" marks findings FIXED, but working tree is byte-identical to Round 1 (${preHashInfo.treeHash.slice(0, 12)}). Apply fixes before Round 2.`
        );
        return EXIT_FAIL;
      }

      console.log(`\n=== [Gate 3 · Scope-Locked Audit Round 2] Repo: ${repo.name} ===`);
      const delta = computeR1ToR2Delta(repo, rec.r1.snapshot, config.diffBudget);
      if (delta.prodChangedLines > config.diffBudget.warnProdLines) {
        console.warn(
          `[WARN] LARGE_R2_FIX_DELTA in "${repo.name}": R1->R2 fix diff touched ${delta.prodChangedLines} production lines (recommended <= ${config.diffBudget.warnProdLines}).\n` +
            `  Large fix diffs risk introducing new regressions and tripping exit 42; if structural flaws are expanding, prefer NEEDS_REDESIGN over patching.`
        );
      }
      const auditDir = path.join(stateDir, "audits", repoArtifactKey(repo.name), rec.runId);
      ensurePrivateDir(auditDir);
      const outPath = path.join(auditDir, "r2.json");
      const prompt = buildRound2Prompt(repo, rec.r1, rec.adjudication, delta);

      const { parsed, raw, durationMs } = invokeCodexAudit({
        repoRoot: repo.absCwd,
        schemaPath: SCHEMA_R2,
        outPath,
        prompt,
        model,
        timeoutMs: config.codexTimeoutMs,
        idleWarningMs: config.codexIdleWarningMs,
        codexRunner,
      });

      const postHashInfo = computeRepoTreeHash(repo.absCwd);
      if (preHashInfo.treeHash !== postHashInfo.treeHash) {
        console.error(
          `[FAIL] TREE_MUTATED_DURING_GATE in "${repo.name}" during Round 2 audit (${preHashInfo.treeHash.slice(0, 12)} -> ${postHashInfo.treeHash.slice(0, 12)}).`
        );
        return EXIT_FAIL;
      }

      const fixedIds = new Set(rec.adjudication.dispositions.filter((d) => d.status === "FIXED").map((d) => d.id));
      const r1BlockingIds = new Set(
        rec.r1.findings.filter((f) => f.severity === "P0" || f.severity === "P1").map((f) => f.id)
      );
      const rejectedBlockingIds = new Set(
        rec.adjudication.dispositions
          .filter((d) => d.status === "REJECTED" && r1BlockingIds.has(d.id))
          .map((d) => d.id)
      );

      const valid = validateRound2Output(parsed, {
        fixedIds,
        rejectedBlockingIds,
        changedFiles: delta.changedFiles,
      });
      if (!valid.ok) {
        console.error(`[FAIL] INVALID_R2_OUTPUT for "${repo.name}":`);
        for (const e of valid.errors) console.error(`  - ${e}`);
        return EXIT_FAIL;
      }

      const reopened = parsed.reopened_ids;
      const disputed = parsed.disputed_rejections;
      const blockingRegs = valid.inScopeRegressions.filter((r) => r.severity === "P0" || r.severity === "P1");
      const outOfScopeCount = valid.outOfScopeRegressions.length;

      const blockingTotal = reopened.length + disputed.length + blockingRegs.length;
      const status = blockingTotal === 0 ? "PASS" : "REDESIGN_REQUIRED";

      let latchTripped = false;
      updateReceipt(stateDir, (r) => {
        const cur = r.auditsByRepo[repo.name];
        if (!cur || cur.runId !== rec.runId) {
          throw new Error(`Audit runId changed concurrently for "${repo.name}".`);
        }
        if (isRepoLatchedForRedesign(cur)) {
          latchTripped = true;
          return;
        }
        if (raw !== undefined) writeFileAtomic(outPath, raw);
        cur.r2 = {
          status,
          repoTreeHash: postHashInfo.treeHash,
          contractHash: config.contractHash,
          adjudicationHash: rec.adjudication.hash,
          head: postHashInfo.head,
          durationMs,
          outPath,
          summary: parsed.summary,
          changedFilesSinceR1: delta.changedFiles,
          reopened_ids: reopened,
          disputed_rejections: disputed,
          new_regressions: valid.inScopeRegressions,
          out_of_scope_regressions_ignored: valid.outOfScopeRegressions,
          timestamp: new Date().toISOString(),
        };
      });
      if (latchTripped) {
        console.error(`[CIRCUIT BREAKER · EXIT ${EXIT_REDESIGN_REQUIRED}] Repo "${repo.name}" became latched concurrently.`);
        return EXIT_REDESIGN_REQUIRED;
      }

      console.log(
        `[Round 2 · ${repo.name}] ${status} (reopened:${reopened.length} disputed:${disputed.length} blocking_regressions:${blockingRegs.length}${outOfScopeCount ? ` ignored_out_of_scope:${outOfScopeCount}` : ""}, ${(durationMs / 1000).toFixed(1)}s)`
      );
      if (parsed.summary) console.log(`  Summary: ${parsed.summary}`);
      for (const r of reopened) {
        console.log(`  - [REOPENED] ${r.id} ${r.file}:${r.line} — ${r.reason}`);
      }
      for (const d of disputed) {
        console.log(`  - [DISPUTED_REJECTION] ${d.id} ${d.file}:${d.line} — ${d.reason}`);
      }
      for (const g of blockingRegs) {
        console.log(`  - [NEW_${g.severity}] ${g.id} ${g.file}:${g.line} — ${g.claim}`);
      }
      if (outOfScopeCount > 0) {
        console.log(`  [INFO] Ignored ${outOfScopeCount} out-of-scope regression item(s) outside R1->R2 fix diff.`);
      }

      if (status === "REDESIGN_REQUIRED") {
        console.error(
          `\n[CIRCUIT BREAKER · EXIT ${EXIT_REDESIGN_REQUIRED}] Blocking defects survived Round 2 in "${repo.name}".\n` +
            `  STOP PATCHING. Report the structural flaw and propose a targeted redesign to the user.`
        );
        finalExit = EXIT_REDESIGN_REQUIRED;
      }
    }
  }

  return finalExit;
}

// ---------------------------------------------------------------------------
// Adjudication Ledger
// ---------------------------------------------------------------------------

export function validateAdjudication(r1Findings, doc) {
  const errors = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc) || !Array.isArray(doc.dispositions)) {
    return { ok: false, errors: ["Adjudication JSON must contain a 'dispositions' array."] };
  }

  const r1ById = new Map();
  for (const f of r1Findings) {
    if (r1ById.has(f.id)) {
      errors.push(`Corrupted Round 1 findings: duplicate finding ID ${f.id}`);
    }
    r1ById.set(f.id, f);
  }
  const blockingIds = new Set(r1Findings.filter((f) => f.severity === "P0" || f.severity === "P1").map((f) => f.id));
  const seen = new Set();
  let hasRedesign = false;

  for (const d of doc.dispositions) {
    if (!d || typeof d !== "object" || Array.isArray(d) || typeof d.id !== "string" || !d.id.trim()) {
      errors.push("Disposition entry missing string 'id'.");
      continue;
    }
    if (seen.has(d.id)) {
      errors.push(`Duplicate disposition for finding ID: ${d.id}`);
      continue;
    }
    seen.add(d.id);
    if (!r1ById.has(d.id)) {
      errors.push(`Unknown finding ID not present in Round 1: ${d.id}`);
      continue;
    }
    if (!["FIXED", "REJECTED", "NEEDS_REDESIGN"].includes(d.status)) {
      errors.push(`Finding ${d.id}: invalid status "${d.status}" (must be FIXED, REJECTED, or NEEDS_REDESIGN).`);
      continue;
    }
    if (d.status === "FIXED") {
      if (typeof d.fix_summary !== "string" || d.fix_summary.trim().length < 6 || PLACEHOLDER_RE.test(d.fix_summary.trim())) {
        errors.push(`Finding ${d.id} (FIXED): 'fix_summary' must be a concrete string (>= 6 chars).`);
      }
      if (typeof d.repro_test !== "string" || d.repro_test.trim().length < 3 || PLACEHOLDER_RE.test(d.repro_test.trim())) {
        errors.push(
          `Finding ${d.id} (FIXED): 'repro_test' must be a concrete string (name of failing-before/passing-after test or smoke verification).`
        );
      }
    } else if (d.status === "REJECTED") {
      if (typeof d.evidence !== "string" || d.evidence.trim().length < 10 || PLACEHOLDER_RE.test(d.evidence.trim())) {
        errors.push(`Finding ${d.id} (REJECTED): 'evidence' must be a concrete string (>= 10 chars).`);
      }
    } else if (d.status === "NEEDS_REDESIGN") {
      hasRedesign = true;
      if (typeof d.reason !== "string" || d.reason.trim().length < 10 || PLACEHOLDER_RE.test(d.reason.trim())) {
        errors.push(`Finding ${d.id} (NEEDS_REDESIGN): 'reason' must be a concrete string (>= 10 chars).`);
      }
    }
  }

  for (const id of blockingIds) {
    if (!seen.has(id)) {
      errors.push(`Missing mandatory disposition for Round 1 blocking finding: ${id}`);
    }
  }

  return { ok: errors.length === 0, errors, hasRedesign };
}

export function cmdAdjudicate({ config, stateDir, repoName, init = false, filePath = null }) {
  if (!repoName) {
    console.error("[ship-gate] adjudicate requires --repo <name>.");
    return EXIT_USAGE;
  }
  const repo = config.repos.find((r) => r.name === repoName);
  if (!repo) {
    console.error(`[ship-gate] Unknown repo: ${repoName}`);
    return EXIT_USAGE;
  }
  const receipt = loadReceipt(stateDir);
  const rec = receipt.auditsByRepo[repo.name];
  if (!rec || !rec.r1) {
    console.error(`[ship-gate] No Round 1 audit found for repo "${repo.name}". Run 'ship-gate audit --round 1' first.`);
    return EXIT_FAIL;
  }
  if (isRepoLatchedForRedesign(rec)) {
    console.error(`[CIRCUIT BREAKER · EXIT ${EXIT_REDESIGN_REQUIRED}] Repo "${repo.name}" is latched in REDESIGN_REQUIRED.`);
    return EXIT_REDESIGN_REQUIRED;
  }
  if (rec.r1.status === "CLEAN") {
    console.log(`[ship-gate] Round 1 for "${repo.name}" was CLEAN; no adjudication needed.`);
    return EXIT_OK;
  }

  const defaultAdjPath = path.join(stateDir, "audits", repoArtifactKey(repo.name), rec.runId, "adjudication.json");

  if (init) {
    const blocking = rec.r1.findings.filter((f) => f.severity === "P0" || f.severity === "P1");
    const template = {
      repo: repo.name,
      runId: rec.runId,
      instructions:
        "Fill status for every P0/P1 finding: FIXED (requires fix_summary + repro_test), REJECTED (requires concrete evidence), or NEEDS_REDESIGN (requires reason; trips circuit breaker).",
      dispositions: blocking.map((f) => ({
        id: f.id,
        severity: f.severity,
        file: `${f.file}:${f.line}`,
        claim: f.claim,
        status: "",
        fix_summary: "",
        repro_test: "",
        evidence: "",
        reason: "",
      })),
    };
    const out = filePath ? path.resolve(filePath) : defaultAdjPath;
    // Never chmod a user-specified external parent directory to 0700
    const isInternal = isPathInsideOrEqual(resolveRealIfExists(stateDir), path.dirname(out));
    writeFileAtomic(out, JSON.stringify(template, null, 2) + "\n", { privateParent: isInternal });
    console.log(`[ship-gate] Adjudication template written to:\n  ${out}`);
    return EXIT_OK;
  }

  const src = filePath ? path.resolve(filePath) : defaultAdjPath;
  if (!fs.existsSync(src)) {
    console.error(`[ship-gate] Adjudication file not found: ${src}\n  Generate one with --init first.`);
    return EXIT_FAIL;
  }
  const doc = JSON.parse(fs.readFileSync(src, "utf8"));
  if (typeof doc.runId !== "string" || doc.runId !== rec.runId) {
    console.error(
      `[ship-gate] Missing or stale adjudication runId (${JSON.stringify(doc.runId)} !== current Round 1 ${rec.runId}). Regenerate with --init.`
    );
    return EXIT_FAIL;
  }

  const check = validateAdjudication(rec.r1.findings, doc);
  if (!check.ok) {
    console.error(`[FAIL] Adjudication validation failed for "${repo.name}":`);
    for (const e of check.errors) console.error(`  - ${e}`);
    return EXIT_FAIL;
  }

  const adjudicationHash = sha256(JSON.stringify(doc.dispositions));

  updateReceipt(stateDir, (r) => {
    const cur = r.auditsByRepo[repo.name];
    if (!cur || cur.runId !== rec.runId) {
      throw new Error(`Audit runId changed concurrently for "${repo.name}".`);
    }
    cur.adjudication = {
      runId: rec.runId,
      hash: adjudicationHash,
      status: check.hasRedesign ? "REDESIGN_REQUIRED" : "RECORDED",
      dispositions: doc.dispositions,
      sourcePath: src,
      timestamp: new Date().toISOString(),
    };
    // Updating adjudication ALWAYS invalidates any prior Round 2 result
    cur.r2 = null;
  });

  if (check.hasRedesign) {
    console.error(
      `[CIRCUIT BREAKER · EXIT ${EXIT_REDESIGN_REQUIRED}] Repo "${repo.name}" escalated NEEDS_REDESIGN. Present structural proposal to user.`
    );
    return EXIT_REDESIGN_REQUIRED;
  }

  const fixedN = doc.dispositions.filter((d) => d.status === "FIXED").length;
  const rejN = doc.dispositions.filter((d) => d.status === "REJECTED").length;
  console.log(
    `[PASS] Adjudication recorded for "${repo.name}" (FIXED:${fixedN}, REJECTED:${rejN}). Next: re-run static, smoke, then 'ship-gate audit --round 2 --repo ${repo.name}'.`
  );
  return EXIT_OK;
}

// ---------------------------------------------------------------------------
// Gate 4: Final Seal & Status
// ---------------------------------------------------------------------------

export function evaluateSeal({ config, stateDir, tier = "full", baseRef = null }) {
  const receipt = loadReceipt(stateDir);
  const current = computeWorkspaceHashes(config);
  const failures = [];
  let redesignRequired = false;
  const rejectedLedger = [];
  const largeDiffOverrides = [];

  // 1. Live protected-paths check + Layer 1 static freshness per repo
  for (const repo of config.repos) {
    const curHash = current.repos[repo.name].treeHash;
    let baseCommit = null;
    if (baseRef) {
      try {
        baseCommit = resolveGitBaseCommit(repo.absCwd, baseRef);
      } catch (err) {
        failures.push(`[base:${repo.name}] ${err.message}`);
        continue;
      }
    }

    const prot = checkProtectedPaths(repo, baseRef);
    if (!prot.ok) {
      failures.push(`[protectedPaths:${repo.name}] ${prot.violations.join("; ")}`);
    }

    const sRec = receipt.staticByRepo[repo.name];
    if (!sRec) {
      failures.push(`[static:${repo.name}] NOT_RUN — run 'ship-gate static --repo ${repo.name}'`);
    } else if (!sRec.passed) {
      failures.push(`[static:${repo.name}] FAILED`);
    } else if (sRec.contractHash !== config.contractHash) {
      failures.push(`[static:${repo.name}] STALE_CONTRACT (config changed since static ran)`);
    } else if (sRec.repoTreeHash !== curHash) {
      failures.push(
        `[static:${repo.name}] STALE_RECEIPT (passed on ${sRec.repoTreeHash.slice(0, 12)}, current tree is ${curHash.slice(0, 12)})`
      );
    }
  }

  // 2. Layer 2 smoke freshness across workspace
  const sm = receipt.smoke;
  if (!sm) {
    failures.push(`[smoke] NOT_RUN — run 'ship-gate smoke'`);
  } else if (!sm.passed) {
    failures.push(`[smoke] FAILED`);
  } else if (sm.contractHash !== config.contractHash) {
    failures.push(`[smoke] STALE_CONTRACT (config changed since smoke ran)`);
  } else if (sm.skipped && config.smokeChecks.length > 0) {
    failures.push(`[smoke] INVALID_SKIP (smokeChecks are configured; cannot use skip receipt)`);
  } else if (sm.workspaceTreeHash !== current.workspaceTreeHash) {
    failures.push(
      `[smoke] STALE_RECEIPT (passed on ${sm.workspaceTreeHash.slice(0, 12)}, current workspace is ${current.workspaceTreeHash.slice(0, 12)})`
    );
  }

  // 3. Layer 3 adversarial audit freshness (only for full tier)
  if (tier === "full") {
    for (const repo of config.repos) {
      const curHash = current.repos[repo.name].treeHash;
      let baseCommit = null;
      let changed = false;
      try {
        baseCommit = baseRef ? resolveGitBaseCommit(repo.absCwd, baseRef) : null;
        changed = repoHasChanges(repo, baseRef);
      } catch (err) {
        failures.push(`[audit:${repo.name}] ${err.message}`);
        continue;
      }

      const aRec = receipt.auditsByRepo[repo.name];
      if (!changed && !aRec) continue;

      if (!aRec || !aRec.r1) {
        failures.push(`[audit:${repo.name}] NOT_RUN — run 'ship-gate audit --round 1 --repo ${repo.name}'`);
        continue;
      }
      if (aRec.contractHash !== config.contractHash) {
        failures.push(`[audit:${repo.name}] STALE_CONTRACT (config changed since audit ran)`);
        continue;
      }
      if ((aRec.baseCommit || null) !== (baseCommit || null)) {
        failures.push(
          `[audit:${repo.name}] BASE_MISMATCH (audited base=${aRec.baseCommit || "working-tree"}, seal requested base=${baseCommit || "working-tree"})`
        );
        continue;
      }

      if (aRec.r1.diffBudget?.allowLargeDiffReason) {
        largeDiffOverrides.push({
          repo: repo.name,
          prodLines: aRec.r1.diffBudget.prodLines,
          maxProdLines: aRec.r1.diffBudget.maxProdLines,
          reason: aRec.r1.diffBudget.allowLargeDiffReason,
        });
      }

      if (aRec.r1.status === "CLEAN") {
        if (aRec.r1.repoTreeHash !== curHash) {
          failures.push(
            `[audit:${repo.name}] STALE_R1 (CLEAN on ${aRec.r1.repoTreeHash.slice(0, 12)}, current tree is ${curHash.slice(0, 12)})`
          );
        }
        continue;
      }

      // R1 had blocking findings -> require valid adjudication + R2 PASS bound to BOTH curHash and adjudicationHash
      if (!aRec.adjudication || aRec.adjudication.runId !== aRec.runId) {
        failures.push(`[audit:${repo.name}] MISSING_ADJUDICATION for Round 1`);
        continue;
      }
      if (aRec.adjudication.status === "REDESIGN_REQUIRED") {
        redesignRequired = true;
        failures.push(`[audit:${repo.name}] REDESIGN_REQUIRED (escalated in adjudication)`);
        continue;
      }

      for (const d of aRec.adjudication.dispositions) {
        if (d.status === "REJECTED") {
          const orig = aRec.r1.findings.find((f) => f.id === d.id);
          rejectedLedger.push({
            repo: repo.name,
            id: d.id,
            severity: orig?.severity || "P1",
            location: orig ? `${orig.file}:${orig.line}` : "",
            claim: orig?.claim || "",
            evidence: d.evidence,
          });
        }
      }

      if (!aRec.r2) {
        failures.push(`[audit:${repo.name}] R2_NOT_RUN — run 'ship-gate audit --round 2 --repo ${repo.name}'`);
      } else if (aRec.r2.status === "REDESIGN_REQUIRED") {
        redesignRequired = true;
        failures.push(`[audit:${repo.name}] REDESIGN_REQUIRED (Round 2 failed circuit breaker)`);
      } else if (aRec.r2.status !== "PASS") {
        failures.push(`[audit:${repo.name}] R2_FAILED (${aRec.r2.status})`);
      } else if (aRec.r2.adjudicationHash !== aRec.adjudication.hash) {
        failures.push(`[audit:${repo.name}] STALE_R2_ADJUDICATION (adjudication changed after Round 2)`);
      } else if (aRec.r2.repoTreeHash !== curHash) {
        failures.push(
          `[audit:${repo.name}] STALE_R2 (PASS on ${aRec.r2.repoTreeHash.slice(0, 12)}, current tree is ${curHash.slice(0, 12)})`
        );
      }
    }
  }

  return {
    ok: failures.length === 0,
    redesignRequired,
    tier,
    current,
    receipt,
    failures,
    rejectedLedger,
    largeDiffOverrides,
  };
}

export function cmdSeal({ config, stateDir, tier = "full", baseRef = null }) {
  if (tier !== "quick" && tier !== "full") {
    console.error(`[ship-gate] --tier must be 'quick' or 'full' (got "${tier}").`);
    return EXIT_USAGE;
  }
  const ev = evaluateSeal({ config, stateDir, tier, baseRef });

  console.log(`\n================================================`);
  console.log(`SHIP-GATE SEAL (${tier.toUpperCase()})`);
  console.log(`Workspace Tree Hash: ${ev.current.workspaceTreeHash.slice(0, 16)}`);
  console.log(`Contract Hash      : ${ev.current.contractHash.slice(0, 16)}`);
  for (const [name, info] of Object.entries(ev.current.repos)) {
    console.log(`  - ${name}: ${info.treeHash.slice(0, 16)} (head: ${info.head.slice(0, 10)}, dirty: ${info.dirtyCount})`);
  }

  if (ev.receipt.smoke?.skipped) {
    console.log(`\n[NOTICE] Smoke skipped with reason: ${ev.receipt.smoke.skipReason}`);
  }

  if (ev.largeDiffOverrides.length > 0) {
    console.log(`\n[TRANSPARENCY · LARGE DIFF OVERRIDES (${ev.largeDiffOverrides.length})]`);
    for (const o of ev.largeDiffOverrides) {
      console.log(`  - [${o.repo}] ${o.prodLines} prod lines (limit ${o.maxProdLines}): ${o.reason}`);
    }
  }

  if (ev.rejectedLedger.length > 0) {
    console.log(`\n[TRANSPARENCY · REJECTED R1 FINDINGS (${ev.rejectedLedger.length})]`);
    for (const r of ev.rejectedLedger) {
      console.log(`  - [${r.repo}:${r.id} ${r.severity}] ${r.location} — ${r.claim}`);
      console.log(`    Counter-evidence: ${r.evidence}`);
    }
  }

  if (ev.ok) {
    console.log(`\nVERDICT: SHIP_GATE_PASS`);
    console.log(`================================================`);
    return EXIT_OK;
  }

  console.error(`\nVERDICT: ${ev.redesignRequired ? "REDESIGN_REQUIRED" : "SHIP_GATE_FAIL"}`);
  for (const f of ev.failures) {
    console.error(`  - ${f}`);
  }
  console.log(`================================================`);
  return ev.redesignRequired ? EXIT_REDESIGN_REQUIRED : EXIT_FAIL;
}

export function cmdStatus({ config, stateDir, baseRef = null }) {
  const receipt = loadReceipt(stateDir);
  const current = computeWorkspaceHashes(config);

  console.log(`Workspace config : ${config.configPath || "(auto-detected)"}`);
  console.log(`State directory  : ${stateDir}`);
  console.log(`Workspace hash   : ${current.workspaceTreeHash.slice(0, 16)}`);
  console.log(`Contract hash    : ${current.contractHash.slice(0, 16)}`);
  console.log("");

  for (const repo of config.repos) {
    const cur = current.repos[repo.name];
    const s = receipt.staticByRepo[repo.name];
    const a = receipt.auditsByRepo[repo.name];
    const sLabel = !s
      ? "NOT_RUN"
      : !s.passed
        ? "FAIL"
        : s.contractHash !== config.contractHash
          ? "STALE_CONTRACT"
          : s.repoTreeHash === cur.treeHash
            ? "FRESH_PASS"
            : "STALE";
    let aLabel = "NOT_RUN";
    if (a?.r2) {
      aLabel = `R2_${a.r2.status}${a.r2.repoTreeHash === cur.treeHash && a.contractHash === config.contractHash ? "" : " (STALE)"}`;
    } else if (a?.r1) {
      aLabel = `R1_${a.r1.status}${a.r1.repoTreeHash === cur.treeHash && a.contractHash === config.contractHash ? "" : " (STALE)"}`;
      if (a.adjudication?.runId === a.runId) aLabel += ` + ADJ_${a.adjudication.status}`;
    } else if (!repoHasChanges(repo, baseRef)) {
      aLabel = "UNCHANGED";
    }
    console.log(
      `Repo ${repo.name}: hash=${cur.treeHash.slice(0, 12)} dirty=${cur.dirtyCount} | static=${sLabel} | audit=${aLabel}`
    );
  }

  const sm = receipt.smoke;
  const smLabel = !sm
    ? "NOT_RUN"
    : !sm.passed
      ? "FAIL"
      : sm.contractHash !== config.contractHash
        ? "STALE_CONTRACT"
        : sm.workspaceTreeHash === current.workspaceTreeHash
          ? sm.skipped
            ? "FRESH_SKIPPED"
            : "FRESH_PASS"
          : "STALE";
  console.log(`Smoke            : ${smLabel}`);
  return EXIT_OK;
}

export function cmdReset({ stateDir }) {
  const sentinelPath = path.join(stateDir, STATE_SENTINEL);
  if (!fs.existsSync(sentinelPath)) {
    console.error(`[ship-gate] Refusing reset: "${stateDir}" does not contain ${STATE_SENTINEL}.`);
    return EXIT_FAIL;
  }
  for (const child of ["receipt.json", LOCK_FILE, "audits", "snapshots"]) {
    fs.rmSync(path.join(stateDir, child), { recursive: true, force: true });
  }
  console.log(`[ship-gate] Cleared receipts, audits, and snapshots in: ${stateDir}`);
  return EXIT_OK;
}

// ---------------------------------------------------------------------------
// CLI Argument Parser
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = {};
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (!tok.startsWith("--")) {
      throw new Error(`Unexpected positional argument: ${tok}`);
    }
    const key = tok.slice(2);
    if (["init", "force", "help"].includes(key)) {
      opts[key] = true;
    } else {
      const val = rest[i + 1];
      if (val === undefined || val.startsWith("--")) {
        throw new Error(`Option --${key} requires a value.`);
      }
      opts[key] = val;
      i++;
    }
  }
  return { command, opts };
}

function printHelp() {
  console.log(`Usage: ship-gate.mjs <command> [options]

Commands:
  status [--cwd <dir>] [--config <file>] [--base <ref>]
  static [--cwd <dir>] [--config <file>] [--repo <name>] [--base <ref>]
  smoke  [--cwd <dir>] [--config <file>] [--cmd <cmd> | --skip-smoke-reason <reason>]
  audit  [--cwd <dir>] [--config <file>] --round <1|2> [--repo <name>] [--base <ref>] [--model <m>] [--allow-large-diff <reason>] [--force]
  adjudicate [--cwd <dir>] [--config <file>] --repo <name> (--init | --file <path>)
  seal   [--cwd <dir>] [--config <file>] --tier <quick|full> [--base <ref>]
  reset  [--cwd <dir>] [--config <file>]

Global Options:
  --state-dir <dir>   Override receipt/snapshot cache directory (must not overlap workspace)

Exit Codes:
  0   PASS
  1   FAIL / STALE / MISSING GATE
  2   USAGE ERROR
  42  REDESIGN_REQUIRED (latched hard circuit breaker after Round 2 or NEEDS_REDESIGN)`);
}

export function runCli(argv) {
  if (!argv.length || argv[0] === "-h" || argv[0] === "--help") {
    printHelp();
    return EXIT_OK;
  }
  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    console.error(`[ship-gate] ${err.message}`);
    return EXIT_USAGE;
  }

  const { command, opts } = parsed;
  const config = loadConfig({ cwd: opts.cwd || process.cwd(), configPath: opts.config || null });
  const stateDir = resolveStateDir(config, opts["state-dir"] || null);

  switch (command) {
    case "status":
      return cmdStatus({ config, stateDir, baseRef: opts.base || null });
    case "static":
      return cmdStatic({ config, stateDir, repoFilter: opts.repo || null, baseRef: opts.base || null });
    case "smoke":
      return cmdSmoke({
        config,
        stateDir,
        overrideCmd: opts.cmd || null,
        skipReason: opts["skip-smoke-reason"] || null,
      });
    case "audit":
      return cmdAudit({
        config,
        stateDir,
        round: opts.round,
        repoFilter: opts.repo || null,
        baseRef: opts.base || null,
        model: opts.model || null,
        force: Boolean(opts.force),
        allowLargeDiff: opts["allow-large-diff"] ?? null,
      });
    case "adjudicate":
      return cmdAdjudicate({
        config,
        stateDir,
        repoName: opts.repo || null,
        init: Boolean(opts.init),
        filePath: opts.file || null,
      });
    case "seal":
      return cmdSeal({
        config,
        stateDir,
        tier: opts.tier || "full",
        baseRef: opts.base || null,
      });
    case "reset":
      return cmdReset({ stateDir });
    default:
      console.error(`[ship-gate] Unknown command: ${command}`);
      printHelp();
      return EXIT_USAGE;
  }
}

const isMain = process.argv[1] && resolveRealIfExists(process.argv[1]) === resolveRealIfExists(__filename);
if (isMain) {
  try {
    process.exitCode = runCli(process.argv.slice(2));
  } catch (err) {
    console.error(`[ship-gate] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = EXIT_FAIL;
  }
}
