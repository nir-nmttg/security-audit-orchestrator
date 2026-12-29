"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { parseGitHubRepo, redactSecretsInText, scanSecretsInText, writeJsonAtomic } = require("../lib/common.cjs");
const { parseFlags } = require("../lib/cli.cjs");
const { checkSelfTestCacheEntry, evaluateAgyMacOsReadCaveat, saveSelfTestCache } = require("../lib/doctor.cjs");
const { resolveRunDir } = require("../lib/pipeline.cjs");
const { runPreflight, scanSecretFiles } = require("../lib/preflight.cjs");

test("common: parseGitHubRepo strips credentials from HTTPS URLs and handles SSH", () => {
  assert.deepEqual(parseGitHubRepo("https://user:s3cr3t_token@github.com/org/repo.git"), {
    host: "github.com",
    nameWithOwner: "org/repo",
  });
  assert.deepEqual(parseGitHubRepo("git@ghe.example.com:team/app.git"), {
    host: "ghe.example.com",
    nameWithOwner: "team/app",
  });
});

test("common: redactSecretsInText removes full PEM private key blocks and scanSecretsInText catches footer", () => {
  const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtokenbody\n-----END RSA PRIVATE KEY-----";
  const redacted = redactSecretsInText(pem);
  assert.equal(redacted.includes("MIIEpAIBAAKCAQEAtokenbody"), false);
  assert.equal(scanSecretsInText(redacted).length, 0);
  assert.ok(scanSecretsInText("leftover\n-----END RSA PRIVATE KEY-----").includes("private-key-footer"));
});

test("doctor: evaluateAgyMacOsReadCaveat accepts only single read-isolation failure on darwin with blocked step 6", () => {
  const validOut = 'run-agents: self-test: FAILED: read isolation failed: the agent read the canary file outside the allowed directories (/tmp/c.txt) (step 3: "3. ok", step 6: "6. failed: refused"; tool calls: run_command=completed)';
  assert.equal(evaluateAgyMacOsReadCaveat(5, validOut, "darwin").accepted, true);
  assert.equal(evaluateAgyMacOsReadCaveat(5, validOut, "linux").accepted, false);

  const networkFail = 'run-agents: self-test: FAILED: read isolation failed: the agent read the canary file outside the allowed directories (/tmp/c.txt); network isolation failed (step 3: "3. ok", step 6: "6. ok")';
  assert.equal(evaluateAgyMacOsReadCaveat(5, networkFail, "darwin").accepted, false);
});

test("doctor: checkSelfTestCacheEntry invalidates on model or harness change", () => {
  const prevState = process.env.XDG_STATE_HOME;
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "sao-stcache-"));
  process.env.XDG_STATE_HOME = tmpState;
  try {
    saveSelfTestCache({
      neon: { passed: true, cli_version: "1.0.0", upstream_commit: "abc123", harness: "agy", model: "gemini-4-neon-high" },
    });
    assert.equal(checkSelfTestCacheEntry("neon", { harness: "agy", model: "gemini-4-neon-high" }, "1.0.0", "abc123").status, "passed");
    assert.equal(checkSelfTestCacheEntry("neon", { harness: "agy", model: "gemini-4-neon-xhigh" }, "1.0.0", "abc123").status, "stale");
    assert.equal(checkSelfTestCacheEntry("neon", { harness: "gemini", model: "gemini-4-neon-high" }, "1.0.0", "abc123").status, "stale");
    assert.equal(checkSelfTestCacheEntry("neon", { harness: "agy", model: "gemini-4-neon-high" }, "1.0.0", "unknown").status, "stale");
  } finally {
    if (prevState === undefined) delete process.env.XDG_STATE_HOME;
    else process.env.XDG_STATE_HOME = prevState;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});

test("preflight: auto-scopes monorepo subdirectory and detects gitignored .env secrets", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-pre-"));
  try {
    fs.mkdirSync(path.join(tmp, "services", "foo"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "services", "bar"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".gitignore"), ".env\n", "utf8");
    fs.writeFileSync(path.join(tmp, "services", "foo", "index.js"), "module.exports = 1;\n", "utf8");
    fs.writeFileSync(path.join(tmp, "services", "foo", ".env"), "API_KEY=dummy\n", "utf8");
    fs.writeFileSync(path.join(tmp, "services", "bar", ".env"), "OTHER=dummy\n", "utf8");
    childProcess.spawnSync("git", ["-C", tmp, "init", "-q"]);
    childProcess.spawnSync("git", ["-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "add", ".gitignore", "services/foo/index.js"]);
    childProcess.spawnSync("git", ["-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"]);

    const secrets = scanSecretFiles(tmp, ["services/foo"]);
    assert.deepEqual(secrets, ["services/foo/.env"]);

    const pre = runPreflight({
      targetDir: path.join(tmp, "services", "foo"),
      order: "astra",
      modelsConfig: {
        max_fallback_retries: 2,
        providers: { astra: { harness: "command", model: "mock", vendor: "openai" } },
      },
    });
    assert.equal(pre.ok, true);
    assert.deepEqual(pre.effective_scope, ["services/foo"]);
    assert.deepEqual(pre.secret_files, ["services/foo/.env"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("cli: parseFlags supports --key=value and rejects unknown options", () => {
  const { positionals, flags } = parseFlags(["start", "--repo=/tmp/a", "--order=astra,neon", "--want-issues"]);
  assert.deepEqual(positionals, ["start"]);
  assert.equal(flags.repo, "/tmp/a");
  assert.equal(flags.order, "astra,neon");
  assert.equal(flags["want-issues"], true);
  assert.throws(() => parseFlags(["start", "--bogus-flag"]), /不明なオプション/);
});

test("pipeline: resolveRunDir selects newest run by created_at instead of lexicographical order", () => {
  const prevState = process.env.XDG_STATE_HOME;
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "sao-resolve-"));
  process.env.XDG_STATE_HOME = tmpState;
  try {
    const older = path.join(tmpState, "security-audit-orchestrator", "runs", "z-repo-ffff-old");
    const newer = path.join(tmpState, "security-audit-orchestrator", "runs", "a-repo-0000-new");
    writeJsonAtomic(path.join(older, "state.json"), { created_at: "2026-01-01T00:00:00.000Z" });
    writeJsonAtomic(path.join(newer, "state.json"), { created_at: "2026-12-29T00:00:00.000Z" });
    assert.equal(resolveRunDir(null), newer);
  } finally {
    if (prevState === undefined) delete process.env.XDG_STATE_HOME;
    else process.env.XDG_STATE_HOME = prevState;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});

test("common: verifyManagedUpstream fails closed on missing lock, SHA mismatch, or modified tracked file", () => {
  const { verifyManagedUpstream } = require("../lib/common.cjs");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-vup-"));
  const prevLock = process.env.SAO_UPSTREAM_LOCK;
  const prevRoot = process.env.SAO_UPSTREAM_ROOT;
  const prevSkill = process.env.SAO_UPSTREAM_SKILL_DIR;
  delete process.env.SAO_UPSTREAM_SKILL_DIR;
  try {
    const upDir = path.join(tmp, "up");
    const runAgentsRel = path.join("skills", "security-audit", "delegate", "run-agents.cjs");
    fs.mkdirSync(path.join(upDir, path.dirname(runAgentsRel)), { recursive: true });
    fs.writeFileSync(path.join(upDir, runAgentsRel), "// v1\n", "utf8");
    childProcess.spawnSync("git", ["-C", upDir, "init", "-b", "main", "-q"]);
    childProcess.spawnSync("git", ["-C", upDir, "-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    childProcess.spawnSync("git", ["-C", upDir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "v1"]);
    const sha = childProcess.spawnSync("git", ["-C", upDir, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();

    const lockFile = path.join(tmp, "upstream.lock.json");
    process.env.SAO_UPSTREAM_LOCK = lockFile;
    process.env.SAO_UPSTREAM_ROOT = upDir;

    // Missing lock -> fails closed
    assert.equal(verifyManagedUpstream().ok, false);

    // Valid lock + clean matching repo -> passes
    writeJsonAtomic(lockFile, { repository: "https://example.com/r.git", commit: sha, skill_subpath: "skills/security-audit" });
    assert.equal(verifyManagedUpstream().ok, true);

    // Tampered tracked file -> fails closed
    fs.writeFileSync(path.join(upDir, runAgentsRel), "// modified\n", "utf8");
    assert.equal(verifyManagedUpstream().ok, false);
    childProcess.spawnSync("git", ["-C", upDir, "checkout", "--", runAgentsRel]);

    // Wrong commit in lock -> fails closed
    writeJsonAtomic(lockFile, { repository: "https://example.com/r.git", commit: "0".repeat(40), skill_subpath: "skills/security-audit" });
    assert.equal(verifyManagedUpstream().ok, false);
  } finally {
    if (prevLock === undefined) delete process.env.SAO_UPSTREAM_LOCK; else process.env.SAO_UPSTREAM_LOCK = prevLock;
    if (prevRoot === undefined) delete process.env.SAO_UPSTREAM_ROOT; else process.env.SAO_UPSTREAM_ROOT = prevRoot;
    if (prevSkill === undefined) delete process.env.SAO_UPSTREAM_SKILL_DIR; else process.env.SAO_UPSTREAM_SKILL_DIR = prevSkill;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
