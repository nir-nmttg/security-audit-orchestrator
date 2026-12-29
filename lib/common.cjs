"use strict";

const childProcess = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const ROOT_MARKER = ".security-audit-orchestrator-root";
const APP_NAME = "security-audit-orchestrator";
const HARD_MAX_MODELS = 3;
const FORBIDDEN_MERGE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function resolveMaxModels(modelsConfig) {
  const configuredMax = ((modelsConfig && modelsConfig.max_fallback_retries) ?? 2) + 1;
  return Math.min(Math.max(1, configuredMax), HARD_MAX_MODELS);
}

function categoryFingerprintMarker(fingerprint) {
  return `<!-- sao:category-fingerprint=${fingerprint} -->`;
}

function findingIdsMarker(findingIds) {
  return `<!-- sao:finding-ids=${(findingIds || []).join(",")} -->`;
}

function extractRecordedFindingIds(issueBody) {
  const m = /<!--\s*sao:finding-ids=([^\s>]+)\s*-->/.exec(String(issueBody || ""));
  if (!m) return new Set();
  return new Set(m[1].split(",").map((x) => x.trim()).filter(Boolean));
}

function isPidAlive(pid) {
  if (!pid || !Number.isInteger(pid)) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function acquirePidLock(lockPath, opts = {}) {
  const formatBusyError = opts.formatBusyError || ((pid) => `既に PID ${pid} で実行中です`);
  const formatAcquireError = opts.formatAcquireError || ((p) => `ロックの取得に失敗しました: ${p}`);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = fs.openSync(lockPath, "wx");
      try {
        const payload = opts.pretty
          ? `${JSON.stringify({ pid: process.pid, started_at: nowIso() }, null, 2)}\n`
          : `${JSON.stringify({ pid: process.pid, started_at: nowIso() })}\n`;
        fs.writeFileSync(fd, payload, "utf8");
      } finally {
        fs.closeSync(fd);
      }
      return () => {
        try {
          const current = fs.existsSync(lockPath) ? readJsonFile(lockPath) : null;
          if (!current || current.pid === process.pid) fs.rmSync(lockPath, { force: true });
        } catch {
          // ignore
        }
      };
    } catch (err) {
      if (err.code !== "EEXIST") throw err;
      let existingPid = null;
      try {
        existingPid = readJsonFile(lockPath).pid;
      } catch {
        existingPid = null;
      }
      if (isPidAlive(existingPid)) {
        throw new Error(formatBusyError(existingPid));
      }
      fs.rmSync(lockPath, { force: true });
    }
  }
  throw new Error(formatAcquireError(lockPath));
}

function findRepoRoot(startDir = __dirname) {
  let dir = path.resolve(startDir);
  while (true) {
    if (fs.existsSync(path.join(dir, ROOT_MARKER))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) {
      throw new Error(`リポジトリルート（${ROOT_MARKER}）が見つかりません: ${startDir}`);
    }
    dir = parent;
  }
}

function getStateDir() {
  const base = process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state");
  return path.join(base, APP_NAME);
}

function getDataDir() {
  const base = process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share");
  return path.join(base, APP_NAME);
}

function getConfigDir() {
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  return path.join(base, APP_NAME);
}

function getOpenCodeConfigDir() {
  return process.env.OPENCODE_CONFIG_DIR || path.join(os.homedir(), ".config", "opencode");
}

function getBinDir() {
  return process.env.SAO_BIN_DIR || path.join(os.homedir(), ".local", "bin");
}

function loadUpstreamConfig(repoRoot = findRepoRoot()) {
  const cfgPath = process.env.SAO_UPSTREAM_CONFIG
    ? path.resolve(process.env.SAO_UPSTREAM_CONFIG)
    : path.join(repoRoot, "config", "upstream.json");
  if (!fs.existsSync(cfgPath)) return null;
  try {
    return readJsonFile(cfgPath);
  } catch (err) {
    throw new Error(`config/upstream.json の読み込みに失敗しました: ${err.message}`);
  }
}

function getUpstreamRoot() {
  if (process.env.SAO_UPSTREAM_ROOT) {
    return path.resolve(process.env.SAO_UPSTREAM_ROOT);
  }
  return path.join(getDataDir(), "vendor", "security-audit-skill");
}

function getUpstreamDir(repoRoot = findRepoRoot()) {
  if (process.env.SAO_UPSTREAM_SKILL_DIR) {
    return path.resolve(process.env.SAO_UPSTREAM_SKILL_DIR);
  }
  const cfg = loadUpstreamConfig(repoRoot);
  const subpath = (cfg && cfg.skill_subpath) || path.join("skills", "security-audit");
  return path.join(getUpstreamRoot(), subpath);
}

function getUpstreamCommit(repoRoot = findRepoRoot()) {
  const upstreamDir = getUpstreamDir(repoRoot);
  const gitRoot = process.env.SAO_UPSTREAM_SKILL_DIR ? upstreamDir : getUpstreamRoot();
  if (fs.existsSync(gitRoot)) {
    const res = childProcess.spawnSync("git", ["-C", gitRoot, "rev-parse", "HEAD"], {
      encoding: "utf8",
      timeout: 5000,
    });
    if (res.status === 0 && res.stdout.trim()) return res.stdout.trim();
  }
  const runAgents = path.join(upstreamDir, "delegate", "run-agents.cjs");
  if (fs.existsSync(runAgents)) {
    try {
      return `sha256:${sha256(fs.readFileSync(runAgents)).slice(0, 24)}`;
    } catch {
      return null;
    }
  }
  return null;
}

function verifyManagedUpstream(repoRoot = findRepoRoot()) {
  const overridden = Boolean(process.env.SAO_UPSTREAM_SKILL_DIR);
  const upstreamDir = getUpstreamDir(repoRoot);
  const runAgents = path.join(upstreamDir, "delegate", "run-agents.cjs");
  const syncScript = path.join(repoRoot, "scripts", "sync-upstream.sh");
  const errors = [];

  if (overridden) {
    const commit = getUpstreamCommit(repoRoot);
    if (!fs.existsSync(runAgents)) {
      errors.push(`SAO_UPSTREAM_SKILL_DIR に run-agents.cjs が見つかりません: ${runAgents}`);
    }
    return {
      ok: errors.length === 0,
      errors,
      overridden: true,
      upstreamDir,
      upstreamCommit: commit,
      branch: null,
    };
  }

  let cfg;
  try {
    cfg = loadUpstreamConfig(repoRoot);
  } catch (err) {
    return {
      ok: false,
      errors: [err.message],
      overridden: false,
      upstreamDir,
      upstreamCommit: null,
      branch: null,
    };
  }

  const repo = cfg && typeof cfg.repository === "string" ? cfg.repository.trim() : "";
  const branch = cfg && typeof cfg.branch === "string" ? cfg.branch.trim() : "main";
  const subpath = cfg && typeof cfg.skill_subpath === "string" ? cfg.skill_subpath.trim() : "";
  const validSubpath = Boolean(subpath && !path.isAbsolute(subpath) && !subpath.split(/[\\/]/).includes(".."));

  if (!cfg || !repo || !branch || !validSubpath) {
    errors.push(`config/upstream.json が存在しないか形式が不正です（${path.join(repoRoot, "config", "upstream.json")}）`);
    return {
      ok: false,
      errors,
      overridden: false,
      upstreamDir,
      upstreamCommit: null,
      branch: null,
    };
  }

  const upstreamRoot = getUpstreamRoot();
  if (!fs.existsSync(upstreamRoot)) {
    errors.push(`upstream スキルが見つかりません: ${upstreamDir}（${syncScript} を実行してください）`);
    return { ok: false, errors, overridden: false, upstreamDir, upstreamCommit: null, branch };
  }
  try {
    if (fs.lstatSync(upstreamRoot).isSymbolicLink()) {
      errors.push(`upstream 配置先がシンボリックリンクのため拒否しました: ${upstreamRoot}`);
      return { ok: false, errors, overridden: false, upstreamDir, upstreamCommit: null, branch };
    }
  } catch {
    // handled below
  }

  const upstreamCommit = getUpstreamCommit(repoRoot);
  if (!upstreamCommit || !/^[0-9a-f]{40}$/.test(upstreamCommit)) {
    errors.push(`upstream 配置先が有効な Git リポジトリではありません: ${upstreamRoot}（${syncScript} を実行してください）`);
  }
  if (!fs.existsSync(runAgents)) {
    errors.push(`upstream の主要ファイル（run-agents.cjs）が見つかりません: ${runAgents}（${syncScript} を実行してください）`);
  }
  const cleanRes = childProcess.spawnSync(
    "git",
    ["--no-optional-locks", "-C", upstreamRoot, "status", "--porcelain", "--untracked-files=no"],
    { encoding: "utf8", timeout: 5000 }
  );
  if (cleanRes.status !== 0 || Boolean((cleanRes.stdout || "").trim())) {
    errors.push(`upstream 配置先に追跡ファイルの改変または欠損があります: ${upstreamRoot}（退避または削除して ${syncScript} を再実行してください）`);
  }

  return {
    ok: errors.length === 0,
    errors,
    overridden: false,
    upstreamDir,
    upstreamCommit,
    branch,
  };
}

function getSelfCommit(repoRoot = findRepoRoot()) {
  const res = childProcess.spawnSync("git", ["-C", repoRoot, "rev-parse", "HEAD"], {
    encoding: "utf8",
    timeout: 5000,
  });
  return res.status === 0 ? res.stdout.trim() : null;
}

function readJsonFile(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function deepMerge(base, override) {
  if (!override || typeof override !== "object" || Array.isArray(override)) return base;
  const out = { ...base };
  for (const [k, v] of Object.entries(override)) {
    if (FORBIDDEN_MERGE_KEYS.has(k)) continue;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const baseVal =
        Object.prototype.hasOwnProperty.call(base, k) &&
        base[k] &&
        typeof base[k] === "object" &&
        !Array.isArray(base[k])
          ? base[k]
          : {};
      out[k] = deepMerge(baseVal, v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function loadConfig(name, repoRoot = findRepoRoot()) {
  const basePath = path.join(repoRoot, "config", `${name}.json`);
  const base = readJsonFile(basePath);
  const userPath = path.join(getConfigDir(), `${name}.json`);
  if (fs.existsSync(userPath)) {
    try {
      const override = readJsonFile(userPath);
      return deepMerge(base, override);
    } catch (err) {
      throw new Error(`ユーザー設定 ${userPath} の読み込みに失敗しました: ${err.message}`);
    }
  }
  return base;
}

function writeFileAtomic(targetPath, content) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(targetPath)}.${process.pid}.${Date.now()}.${crypto.randomBytes(3).toString("hex")}.tmp`);
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, targetPath);
}

function writeJsonAtomic(targetPath, data) {
  writeFileAtomic(targetPath, `${JSON.stringify(data, null, 2)}\n`);
}

function appendJsonl(targetPath, record) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.appendFileSync(targetPath, `${JSON.stringify(record)}\n`, "utf8");
}

function readJsonl(targetPath) {
  if (!fs.existsSync(targetPath)) return [];
  const raw = fs.readFileSync(targetPath, "utf8");
  const rows = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      rows.push(JSON.parse(line));
    } catch {
      // Ignore truncated trailing line on abrupt crash
    }
  }
  return rows;
}

function expandHome(value) {
  if (!value || typeof value !== "string") return value;
  if (value === "~") return os.homedir();
  if (value.startsWith("~/")) return path.join(os.homedir(), value.slice(2));
  return value;
}

function getExtraCliDirs() {
  return [path.join(os.homedir(), ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin"];
}

function buildEnhancedPath(extraBinPath = null) {
  const current = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  const additions = [];
  if (extraBinPath) additions.push(path.dirname(extraBinPath));
  additions.push(...getExtraCliDirs());
  const seen = new Set(current);
  const merged = [...current];
  for (const dir of additions) {
    if (dir && !seen.has(dir)) {
      seen.add(dir);
      merged.push(dir);
    }
  }
  return merged.join(path.delimiter);
}

function resolveCli(nameOrPath) {
  if (!nameOrPath) return null;
  const expanded = expandHome(nameOrPath);
  if (expanded.includes(path.sep)) {
    try {
      const stat = fs.statSync(expanded);
      if (stat.isFile()) {
        fs.accessSync(expanded, fs.constants.X_OK);
        return expanded;
      }
      return null;
    } catch {
      return null;
    }
  }
  const pathDirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  const seen = new Set();
  for (const dir of [...pathDirs, ...getExtraCliDirs()]) {
    if (seen.has(dir)) continue;
    seen.add(dir);
    const candidate = path.join(dir, expanded);
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch {
      // continue
    }
  }
  return null;
}

function getCliVersion(cliPath) {
  if (!cliPath) return null;
  const res = childProcess.spawnSync(cliPath, ["--version"], {
    encoding: "utf8",
    timeout: 10000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (res.status === 0) {
    const text = (res.stdout || res.stderr || "").trim();
    const first = text.split(/\r?\n/)[0];
    if (first) return first;
  }
  try {
    const stat = fs.statSync(fs.realpathSync(cliPath));
    return `stat:${Math.floor(stat.mtimeMs)}:${stat.size}`;
  } catch {
    return null;
  }
}

function sha256(text) {
  return crypto.createHash("sha256").update(String(text)).digest("hex");
}

function slugify(text) {
  return String(text || "unknown")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64) || "item";
}

function parseGitHubRepo(remoteUrl) {
  if (!remoteUrl || typeof remoteUrl !== "string") return null;
  const trimmed = remoteUrl.trim();
  // SCP-style SSH: [user@]host:owner/repo(.git)
  let m = /^(?:[^@/\s]+@)?([^:/\s]+):([^/\s]+\/[^/\s]+?)(?:\.git)?$/.exec(trimmed);
  if (m && !/^https?$/i.test(m[1]) && !/^ssh$/i.test(m[1])) {
    return { host: m[1].toLowerCase(), nameWithOwner: m[2].replace(/^\/+/, "") };
  }
  // URL style (https://, http://, ssh://) — always strip username/password via URL parser
  if (/^(?:https?|ssh):\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const host = parsed.hostname.toLowerCase();
      const parts = parsed.pathname.replace(/^\/+/, "").replace(/\.git$/i, "").split("/").filter(Boolean);
      if (host && parts.length === 2) {
        return { host, nameWithOwner: `${parts[0]}/${parts[1]}` };
      }
    } catch {
      return null;
    }
  }
  return null;
}

function getGitInfo(targetDir) {
  const requestedDir = fs.realpathSync(path.resolve(targetDir));
  const top = childProcess.spawnSync("git", ["-C", requestedDir, "rev-parse", "--show-toplevel"], {
    encoding: "utf8",
    timeout: 5000,
  });
  if (top.status !== 0) {
    return {
      isGit: false,
      root: requestedDir,
      requestedDir,
      relativeScope: null,
      commit: null,
      dirty: false,
      githubHost: null,
      githubRepo: null,
      repoSlug: slugify(path.basename(requestedDir)),
    };
  }
  const root = fs.realpathSync(top.stdout.trim());
  const rel = path.relative(root, requestedDir).split(path.sep).join("/");
  const relativeScope = rel && rel !== "." && !rel.startsWith("..") ? rel : null;
  const sha = childProcess.spawnSync("git", ["-C", root, "rev-parse", "HEAD"], { encoding: "utf8", timeout: 5000 });
  const status = childProcess.spawnSync("git", ["-C", root, "status", "--porcelain"], { encoding: "utf8", timeout: 5000 });
  const remote = childProcess.spawnSync("git", ["-C", root, "remote", "get-url", "origin"], { encoding: "utf8", timeout: 5000 });
  const remoteUrl = remote.status === 0 ? remote.stdout.trim() : null;
  const parsed = parseGitHubRepo(remoteUrl);
  return {
    isGit: true,
    root,
    requestedDir,
    relativeScope,
    commit: sha.status === 0 ? sha.stdout.trim() : null,
    dirty: status.status === 0 && Boolean(status.stdout.trim()),
    githubHost: parsed ? parsed.host : null,
    githubRepo: parsed ? parsed.nameWithOwner : null,
    repoSlug: slugify(parsed ? parsed.nameWithOwner.replace("/", "-") : path.basename(root)),
  };
}

const PEM_BLOCK_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|$)/g;

const SECRET_CONTENT_PATTERNS = [
  { name: "private-key-header", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/ },
  { name: "private-key-footer", re: /-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/ },
  { name: "github-token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { name: "github-pat", re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "openai-key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/ },
  { name: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/ },
  { name: "slack-token", re: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/ },
  { name: "generic-bearer", re: /\bAuthorization:\s*Bearer\s+[A-Za-z0-9._-]{24,}\b/i },
];

function scanSecretsInText(text) {
  const hits = [];
  const source = String(text || "");
  for (const { name, re } of SECRET_CONTENT_PATTERNS) {
    if (re.test(source)) hits.push(name);
  }
  return hits;
}

function redactSecretsInText(text) {
  let out = String(text || "").replace(PEM_BLOCK_RE, "[REDACTED_PRIVATE_KEY]");
  for (const { re } of SECRET_CONTENT_PATTERNS) {
    const globalRe = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
    out = out.replace(globalRe, "[REDACTED_SECRET]");
  }
  return out;
}

function nowIso() {
  return new Date().toISOString();
}

function runTimestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
}

module.exports = {
  APP_NAME,
  HARD_MAX_MODELS,
  ROOT_MARKER,
  SECRET_CONTENT_PATTERNS,
  acquirePidLock,
  appendJsonl,
  buildEnhancedPath,
  categoryFingerprintMarker,
  deepMerge,
  expandHome,
  extractRecordedFindingIds,
  findRepoRoot,
  findingIdsMarker,
  getBinDir,
  getCliVersion,
  getConfigDir,
  getDataDir,
  getExtraCliDirs,
  getGitInfo,
  getOpenCodeConfigDir,
  getSelfCommit,
  getStateDir,
  getUpstreamCommit,
  getUpstreamDir,
  getUpstreamRoot,
  isPidAlive,
  loadConfig,
  loadUpstreamConfig,
  nowIso,
  parseGitHubRepo,
  readJsonFile,
  readJsonl,
  redactSecretsInText,
  resolveCli,
  resolveMaxModels,
  runTimestamp,
  scanSecretsInText,
  sha256,
  slugify,
  verifyManagedUpstream,
  writeFileAtomic,
  writeJsonAtomic,
};
