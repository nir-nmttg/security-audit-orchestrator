"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { findRepoRoot, writeJsonAtomic } = require("../lib/common.cjs");

const REPO_ROOT = findRepoRoot(__dirname);

function runGit(dir, args) {
  const res = childProcess.spawnSync("git", ["-C", dir, ...args], { encoding: "utf8" });
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr || res.stdout}`);
  return res.stdout.trim();
}

test("update-skills.sh: blocks on active run.lock, dirty tree, non-default branch, and succeeds fast-forward update", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-upd-"));
  try {
    // 1. Create a local upstream fixture repository
    const upstreamOrigin = path.join(tmp, "upstream-origin");
    const runAgentsRel = path.join("skills", "security-audit", "delegate", "run-agents.cjs");
    fs.mkdirSync(path.join(upstreamOrigin, path.dirname(runAgentsRel)), { recursive: true });
    fs.writeFileSync(path.join(upstreamOrigin, runAgentsRel), "// upstream v1\n", "utf8");
    runGit(upstreamOrigin, ["init", "-b", "main", "-q"]);
    runGit(upstreamOrigin, ["-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    runGit(upstreamOrigin, ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "v1"]);

    // 2. Create a bare origin repo and main checkout containing the current repo's scripts/bin/lib/config/opencode
    const bareOrigin = path.join(tmp, "self-origin.git");
    fs.mkdirSync(bareOrigin, { recursive: true });
    runGit(bareOrigin, ["init", "--bare", "-b", "main", "-q"]);

    const seedDir = path.join(tmp, "seed");
    fs.mkdirSync(seedDir, { recursive: true });
    for (const rel of [".security-audit-orchestrator-root", "package.json", "bin", "config", "lib", "opencode", "scripts"]) {
      fs.cpSync(path.join(REPO_ROOT, rel), path.join(seedDir, rel), { recursive: true });
    }
    runGit(seedDir, ["init", "-b", "main", "-q"]);
    runGit(seedDir, ["-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    runGit(seedDir, ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "initial"]);
    runGit(seedDir, ["remote", "add", "origin", bareOrigin]);
    runGit(seedDir, ["push", "-q", "-u", "origin", "main"]);

    const mainCheckout = path.join(tmp, "main-checkout");
    const cloneRes = childProcess.spawnSync("git", ["clone", "-q", bareOrigin, mainCheckout], { encoding: "utf8" });
    assert.equal(cloneRes.status, 0, cloneRes.stderr);

    // Push a second commit to origin/main from seedDir so mainCheckout is behind by 1 commit
    fs.writeFileSync(path.join(seedDir, "UPDATE_MARKER.txt"), "v2\n", "utf8");
    runGit(seedDir, ["-c", "user.name=t", "-c", "user.email=t@t", "add", "UPDATE_MARKER.txt"]);
    runGit(seedDir, ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "v2"]);
    runGit(seedDir, ["push", "-q", "origin", "main"]);
    const expectedHead = runGit(seedDir, ["rev-parse", "HEAD"]);
    const initialHead = runGit(mainCheckout, ["rev-parse", "HEAD"]);
    assert.notEqual(initialHead, expectedHead);

    const cfgFile = path.join(tmp, "upstream.json");
    writeJsonAtomic(cfgFile, {
      name: "fixture",
      repository: upstreamOrigin,
      branch: "main",
      skill_subpath: "skills/security-audit",
    });

    const stateDir = path.join(tmp, "state");
    const ocDir = path.join(tmp, "opencode");
    const binDir = path.join(tmp, "bin");
    const stubDir = path.join(tmp, "stubs");
    const upRoot = path.join(tmp, "vendor-upstream");
    // Place fast-exit stubs ahead of system PATH so `sao doctor` never invokes real external CLIs
    fs.mkdirSync(stubDir, { recursive: true });
    for (const cliName of ["codex", "agy", "claude", "gh", "ollama", "opencode"]) {
      fs.writeFileSync(path.join(stubDir, cliName), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    }
    const env = {
      ...process.env,
      HOME: tmp,
      XDG_STATE_HOME: stateDir,
      XDG_DATA_HOME: path.join(tmp, "share"),
      XDG_CONFIG_HOME: path.join(tmp, "config"),
      OPENCODE_CONFIG_DIR: ocDir,
      SAO_BIN_DIR: binDir,
      SAO_UPSTREAM_CONFIG: cfgFile,
      SAO_UPSTREAM_ROOT: upRoot,
      PATH: `${stubDir}:${binDir}:${process.env.PATH || ""}`,
    };
    delete env.SAO_UPSTREAM_SKILL_DIR;
    const updateScript = path.join(mainCheckout, "scripts", "update-skills.sh");

    // A. Active run.lock blocks update BEFORE advancing HEAD
    const lockPath = path.join(stateDir, "security-audit-orchestrator", "runs", "r-active", "run.lock");
    writeJsonAtomic(lockPath, { pid: process.pid });
    const rLocked = childProcess.spawnSync("bash", [updateScript], { encoding: "utf8", env });
    assert.notEqual(rLocked.status, 0);
    assert.match(rLocked.stderr, /実行中の監査ジョブ/);
    assert.equal(runGit(mainCheckout, ["rev-parse", "HEAD"]), initialHead);
    fs.rmSync(lockPath, { force: true });

    // B. Dirty tracked file blocks update
    const pkgPath = path.join(mainCheckout, "package.json");
    const origPkg = fs.readFileSync(pkgPath, "utf8");
    fs.writeFileSync(pkgPath, `${origPkg}\n`, "utf8");
    const rDirty = childProcess.spawnSync("bash", [updateScript], { encoding: "utf8", env });
    assert.notEqual(rDirty.status, 0);
    assert.match(rDirty.stdout, /未コミットの変更/);
    assert.equal(runGit(mainCheckout, ["rev-parse", "HEAD"]), initialHead);
    fs.writeFileSync(pkgPath, origPkg, "utf8");

    // C. Non-default branch blocks update
    runGit(mainCheckout, ["checkout", "-q", "-b", "feature-x"]);
    const rBranch = childProcess.spawnSync("bash", [updateScript], { encoding: "utf8", env });
    assert.notEqual(rBranch.status, 0);
    assert.match(rBranch.stdout, /既定ブランチ（main）ではない/);
    runGit(mainCheckout, ["checkout", "-q", "main"]);

    // D. Clean default branch fast-forwards, syncs upstream, links into isolated dirs, and runs doctor
    const expectedUpstreamHead = runGit(upstreamOrigin, ["rev-parse", "HEAD"]);
    const rOk = childProcess.spawnSync("bash", [updateScript], { encoding: "utf8", env });
    assert.equal(rOk.status, 0, `${rOk.stdout}\n${rOk.stderr}`);
    assert.equal(runGit(mainCheckout, ["rev-parse", "HEAD"]), expectedHead);
    assert.equal(runGit(upRoot, ["rev-parse", "HEAD"]), expectedUpstreamHead);
    assert.equal(fs.lstatSync(path.join(binDir, "sao")).isSymbolicLink(), true);
    assert.equal(fs.readlinkSync(path.join(binDir, "sao")), fs.realpathSync(path.join(mainCheckout, "bin", "sao")));
    assert.equal(
      fs.lstatSync(path.join(ocDir, "commands", "security-audit-orchestrator.md")).isSymbolicLink(),
      true
    );
    assert.match(rOk.stdout, /upstream synced/);
    assert.match(rOk.stdout, /# security-audit-orchestrator 診断結果/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
