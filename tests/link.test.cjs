"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { findRepoRoot } = require("../lib/common.cjs");

const REPO_ROOT = findRepoRoot(__dirname);
const LINK_SCRIPT = path.join(REPO_ROOT, "scripts", "link-skills.sh");

function runLink(args, env) {
  return childProcess.spawnSync("bash", [LINK_SCRIPT, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

test("link-skills.sh: fresh install, idempotency, foreign file protection, --backup-replace, --check, --unlink", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "sao-link-"));
  const ocDir = path.join(tmpHome, ".config", "opencode");
  const binDir = path.join(tmpHome, ".local", "bin");
  const stateDir = path.join(tmpHome, ".local", "state");
  const env = {
    HOME: tmpHome,
    OPENCODE_CONFIG_DIR: ocDir,
    SAO_BIN_DIR: binDir,
    XDG_STATE_HOME: stateDir,
    PATH: `${binDir}:${process.env.PATH || ""}`,
  };

  try {
    // Place a pre-existing foreign file to verify protection
    fs.mkdirSync(path.join(ocDir, "commands"), { recursive: true });
    const cmdDest = path.join(ocDir, "commands", "security-audit-orchestrator.md");
    fs.writeFileSync(cmdDest, "user custom command\n", "utf8");

    // 1. Fresh install skips foreign file, links others (skip network upstream sync in isolated HOME test)
    const r1 = runLink(["--no-upstream"], env);
    assert.equal(r1.status, 0, r1.stderr);
    assert.match(r1.stderr, /skip\s+security-audit-orchestrator\.md/);
    assert.equal(fs.readFileSync(cmdDest, "utf8"), "user custom command\n");
    assert.equal(fs.lstatSync(path.join(binDir, "sao")).isSymbolicLink(), true);

    // 2. --check fails because of foreign file
    const chkFail = runLink(["--check", "--no-upstream"], env);
    assert.notEqual(chkFail.status, 0);

    // 3. --backup-replace backs up foreign file and links
    const r2 = runLink(["--backup-replace", "--no-upstream"], env);
    assert.equal(r2.status, 0, r2.stderr);
    assert.match(r2.stderr, /backup/);
    assert.equal(fs.lstatSync(cmdDest).isSymbolicLink(), true);

    // 4. Re-run is idempotent
    const r3 = runLink(["--no-upstream"], env);
    assert.equal(r3.status, 0);
    assert.match(r3.stdout, /linked\s+sao/);

    // 5. --check passes
    const chkOk = runLink(["--check", "--no-upstream"], env);
    assert.equal(chkOk.status, 0, chkOk.stderr);

    // 6. --unlink removes only self-managed links and preserves foreign files
    const foreignCmd = path.join(ocDir, "commands", "my-other-cmd.md");
    fs.writeFileSync(foreignCmd, "keep me\n", "utf8");
    const rUnlink = runLink(["--unlink"], env);
    assert.equal(rUnlink.status, 0, rUnlink.stderr);
    assert.equal(fs.existsSync(path.join(binDir, "sao")), false);
    assert.equal(fs.existsSync(cmdDest), false);
    assert.equal(fs.readFileSync(foreignCmd, "utf8"), "keep me\n");
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("link-skills.sh: default install and --check integrate with sync-upstream.sh and abort before linking on sync failure", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-link-up-"));
  try {
    const originRepo = path.join(tmp, "origin");
    const runAgentsRel = path.join("skills", "security-audit", "delegate", "run-agents.cjs");
    fs.mkdirSync(path.join(originRepo, path.dirname(runAgentsRel)), { recursive: true });
    fs.writeFileSync(path.join(originRepo, runAgentsRel), "// ok\n", "utf8");
    childProcess.spawnSync("git", ["-C", originRepo, "init", "-b", "main", "-q"]);
    childProcess.spawnSync("git", ["-C", originRepo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    childProcess.spawnSync("git", ["-C", originRepo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"]);
    const sha = childProcess.spawnSync("git", ["-C", originRepo, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();

    const lockFile = path.join(tmp, "upstream.lock.json");
    fs.writeFileSync(
      lockFile,
      JSON.stringify({ name: "fixture", repository: originRepo, commit: sha, skill_subpath: "skills/security-audit" }),
      "utf8"
    );

    const ocDir = path.join(tmp, ".config", "opencode");
    const binDir = path.join(tmp, ".local", "bin");
    const upRoot = path.join(tmp, "upstream-root");
    const env = {
      HOME: tmp,
      OPENCODE_CONFIG_DIR: ocDir,
      SAO_BIN_DIR: binDir,
      XDG_STATE_HOME: path.join(tmp, "state"),
      SAO_UPSTREAM_LOCK: lockFile,
      SAO_UPSTREAM_ROOT: upRoot,
      PATH: `${binDir}:${process.env.PATH || ""}`,
    };

    // Failing upstream sync MUST NOT create links
    const badEnv = { ...env, SAO_UPSTREAM_LOCK: path.join(tmp, "missing.lock.json") };
    const rFail = runLink([], badEnv);
    assert.notEqual(rFail.status, 0);
    assert.equal(fs.existsSync(path.join(binDir, "sao")), false);

    // Default install syncs upstream AND links cleanly, and --check passes
    const rOk = runLink([], env);
    assert.equal(rOk.status, 0, rOk.stderr);
    assert.match(rOk.stdout, /upstream synced/);
    const chk = runLink(["--check"], env);
    assert.equal(chk.status, 0, chk.stderr);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
