"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { findRepoRoot, writeJsonAtomic } = require("../lib/common.cjs");

const REPO_ROOT = findRepoRoot(__dirname);
const SYNC_SCRIPT = path.join(REPO_ROOT, "scripts", "sync-upstream.sh");

test("sync-upstream.sh: clones at pinned SHA, fetches new commit on lock bump, rejects symlinks, modified tracked files, active run.lock, and non-git dir", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-sync-"));
  try {
    // 1. Build a local upstream git repository with ONLY v1 initially so v2 genuinely tests git fetch
    const originRepo = path.join(tmp, "origin-upstream");
    const runAgentsRel = path.join("skills", "security-audit", "delegate", "run-agents.cjs");
    fs.mkdirSync(path.join(originRepo, path.dirname(runAgentsRel)), { recursive: true });
    fs.writeFileSync(path.join(originRepo, runAgentsRel), "// v1\n", "utf8");
    childProcess.spawnSync("git", ["-C", originRepo, "init", "-b", "main", "-q"]);
    childProcess.spawnSync("git", ["-C", originRepo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    childProcess.spawnSync("git", ["-C", originRepo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "v1"]);
    const sha1 = childProcess.spawnSync("git", ["-C", originRepo, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();

    const lockFile = path.join(tmp, "upstream.lock.json");
    const targetDir = path.join(tmp, "installed-upstream");
    const stateDir = path.join(tmp, "state");
    const env = { ...process.env, SAO_UPSTREAM_LOCK: lockFile, SAO_UPSTREAM_ROOT: targetDir, XDG_STATE_HOME: stateDir };

    writeJsonAtomic(lockFile, {
      name: "fixture",
      repository: originRepo,
      commit: sha1,
      skill_subpath: "skills/security-audit",
    });

    // --check fails when missing
    const c1 = childProcess.spawnSync("bash", [SYNC_SCRIPT, "--check"], { encoding: "utf8", env });
    assert.notEqual(c1.status, 0);

    // Fresh sync clones and checks out sha1
    const s1 = childProcess.spawnSync("bash", [SYNC_SCRIPT], { encoding: "utf8", env });
    assert.equal(s1.status, 0, s1.stderr);
    assert.match(s1.stdout, /upstream synced/);
    assert.equal(fs.readFileSync(path.join(targetDir, runAgentsRel), "utf8"), "// v1\n");

    // Idempotent re-run and --check pass
    const s2 = childProcess.spawnSync("bash", [SYNC_SCRIPT], { encoding: "utf8", env });
    assert.equal(s2.status, 0, s2.stderr);
    assert.match(s2.stdout, /upstream ok/);
    const c2 = childProcess.spawnSync("bash", [SYNC_SCRIPT, "--check"], { encoding: "utf8", env });
    assert.equal(c2.status, 0, c2.stderr);

    // Symlink pointing to synced directory (with and without trailing slash) MUST be rejected
    const symlinkTarget = path.join(tmp, "symlink-upstream");
    fs.symlinkSync(targetDir, symlinkTarget);
    const symSync = childProcess.spawnSync("bash", [SYNC_SCRIPT], { encoding: "utf8", env: { ...env, SAO_UPSTREAM_ROOT: symlinkTarget } });
    assert.notEqual(symSync.status, 0);
    const symTrailing = childProcess.spawnSync("bash", [SYNC_SCRIPT, "--check"], { encoding: "utf8", env: { ...env, SAO_UPSTREAM_ROOT: `${symlinkTarget}/` } });
    assert.notEqual(symTrailing.status, 0);

    // Modified tracked file MUST fail --check and refuse silent overwrite
    fs.writeFileSync(path.join(targetDir, runAgentsRel), "// tampered\n", "utf8");
    const cMod = childProcess.spawnSync("bash", [SYNC_SCRIPT, "--check"], { encoding: "utf8", env });
    assert.notEqual(cMod.status, 0);
    const sMod = childProcess.spawnSync("bash", [SYNC_SCRIPT], { encoding: "utf8", env });
    assert.notEqual(sMod.status, 0);
    // Restore clean tracked file for next step
    childProcess.spawnSync("git", ["-C", targetDir, "checkout", "--", runAgentsRel]);

    // NOW create v2 in originRepo AFTER initial clone so sync genuinely tests git fetch
    fs.writeFileSync(path.join(originRepo, runAgentsRel), "// v2\n", "utf8");
    childProcess.spawnSync("git", ["-C", originRepo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    childProcess.spawnSync("git", ["-C", originRepo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "v2"]);
    const sha2 = childProcess.spawnSync("git", ["-C", originRepo, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();

    writeJsonAtomic(lockFile, {
      name: "fixture",
      repository: originRepo,
      commit: sha2,
      skill_subpath: "skills/security-audit",
    });

    // Active run.lock blocks switching upstream while an audit is running
    const runLock = path.join(stateDir, "security-audit-orchestrator", "runs", "r1", "run.lock");
    writeJsonAtomic(runLock, { pid: process.pid });
    const sBlocked = childProcess.spawnSync("bash", [SYNC_SCRIPT], { encoding: "utf8", env });
    assert.notEqual(sBlocked.status, 0);
    fs.rmSync(runLock, { force: true });

    // Without lock, sync fetches sha2 cleanly
    const c3 = childProcess.spawnSync("bash", [SYNC_SCRIPT, "--check"], { encoding: "utf8", env });
    assert.notEqual(c3.status, 0);
    const s3 = childProcess.spawnSync("bash", [SYNC_SCRIPT], { encoding: "utf8", env });
    assert.equal(s3.status, 0, s3.stderr);
    assert.equal(fs.readFileSync(path.join(targetDir, runAgentsRel), "utf8"), "// v2\n");

    // Refuses to overwrite non-git existing directory
    const foreignDir = path.join(tmp, "foreign-dir");
    fs.mkdirSync(foreignDir, { recursive: true });
    fs.writeFileSync(path.join(foreignDir, "keep.txt"), "keep", "utf8");
    const sForeign = childProcess.spawnSync("bash", [SYNC_SCRIPT], {
      encoding: "utf8",
      env: { ...env, SAO_UPSTREAM_ROOT: foreignDir },
    });
    assert.notEqual(sForeign.status, 0);
    assert.equal(fs.readFileSync(path.join(foreignDir, "keep.txt"), "utf8"), "keep");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
