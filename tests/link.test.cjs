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

    // 1. Fresh install skips foreign file, links others
    const r1 = runLink([], env);
    assert.equal(r1.status, 0, r1.stderr);
    assert.match(r1.stderr, /skip\s+security-audit-orchestrator\.md/);
    assert.equal(fs.readFileSync(cmdDest, "utf8"), "user custom command\n");
    assert.equal(fs.lstatSync(path.join(binDir, "sao")).isSymbolicLink(), true);

    // 2. --check fails because of foreign file
    const chkFail = runLink(["--check"], env);
    assert.notEqual(chkFail.status, 0);

    // 3. --backup-replace backs up foreign file and links
    const r2 = runLink(["--backup-replace"], env);
    assert.equal(r2.status, 0, r2.stderr);
    assert.match(r2.stderr, /backup/);
    assert.equal(fs.lstatSync(cmdDest).isSymbolicLink(), true);

    // 4. Re-run is idempotent
    const r3 = runLink([], env);
    assert.equal(r3.status, 0);
    assert.match(r3.stdout, /linked\s+sao/);

    // 5. --check passes
    const chkOk = runLink(["--check"], env);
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
