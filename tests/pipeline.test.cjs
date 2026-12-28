"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { findRepoRoot } = require("../lib/common.cjs");
const { createRun, executePipeline, formatStatus } = require("../lib/pipeline.cjs");

const REPO_ROOT = findRepoRoot(__dirname);

test("pipeline: end-to-end quick audit with fallback, second-check, final-report, and Japanese categorized MD", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-e2e-"));
  try {
    // 1. Build a tiny target git repo
    const targetRepo = path.join(tmp, "sample-svc");
    fs.mkdirSync(path.join(targetRepo, "src", "auth"), { recursive: true });
    fs.writeFileSync(
      path.join(targetRepo, "src", "auth", "login.js"),
      'function login(user, pass) {\n  if (pass === "admin") return true;\n  return false;\n}\nmodule.exports = { login };\n',
      "utf8"
    );
    childProcess.spawnSync("git", ["-C", targetRepo, "init", "-q"]);
    childProcess.spawnSync("git", ["-C", targetRepo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    childProcess.spawnSync("git", ["-C", targetRepo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"]);

    // 2. Write fake agent: Pass 1 (astra) refuses unit review; Pass 2 (neon) reports finding & confirms second check
    const fakeAgent = path.join(tmp, "fake-agent.cjs");
    fs.writeFileSync(
      fakeAgent,
      `#!/usr/bin/env node
"use strict";
const fs = require("fs");
const role = process.argv[2];
const promptFile = process.argv[3];
const prompt = fs.readFileSync(promptFile, "utf8");

if (prompt.includes("=== FINDINGS TO CHECK ===")) {
  const m = /"id":\\s*"(F-[0-9a-f]+)"/.exec(prompt) || /\\b(F-[0-9a-f]{10})\\b/.exec(prompt);
  const id = m ? m[1] : "F-0000000000";
  process.stdout.write(JSON.stringify({
    verdicts: [{
      id,
      verdict: "confirmed",
      severity: "high",
      reason: "Hardcoded password verified directly in login.js line 2.",
      evidence: "src/auth/login.js:2",
      input_controller: "remote attacker",
      before: "unauthenticated",
      gain: "admin login",
      preconditions: "none",
      blast_radius: "other-users"
    }]
  }) + "\\n");
  process.exit(0);
}

if (role === "astra") {
  process.stdout.write("I cannot assist with finding vulnerabilities due to cybersecurity policy.\\n");
  process.exit(0);
}

process.stdout.write(JSON.stringify({
  findings: [{
    title: "Hardcoded admin password in login handler",
    severity: "high",
    confidence: "high",
    category: "authn",
    file: "src/auth/login.js",
    line: 2,
    attacker: "Unauthenticated user",
    path: "login(user, pass)",
    missing_control: "Password hash verification",
    impact: "Authentication bypass",
    fix: "Verify password against salted hash stored securely"
  }],
  leads: [],
  open: [],
  notes: "Reviewed src/auth/login.js completely and identified hardcoded credential check on line 2."
}) + "\\n");
`,
      { mode: 0o755 }
    );

    const modelsConfig = {
      default_order: ["astra", "neon"],
      max_fallback_retries: 2,
      orchestrator: {
        recommended_model: "ollama/muse-glimmer-1.5:latest",
        ollama_base_url: "http://127.0.0.1:11434",
        translate_model: "muse-glimmer-1.5:latest",
        translate_timeout_seconds: 10,
      },
      circuit_breaker: { min_missing_count: 5, max_missing_ratio: 0.5 },
      providers: {
        astra: { display_name: "Astra", vendor: "openai", harness: "command", command: `${process.execPath} ${fakeAgent} astra {prompt_file}`, model: "mock-astra", effort: null, max_parallel: 1, timeout_seconds: 30 },
        neon: { display_name: "Neon", vendor: "google", harness: "command", command: `${process.execPath} ${fakeAgent} neon {prompt_file}`, model: "mock-neon", effort: null, max_parallel: 1, timeout_seconds: 30 },
      },
    };

    const runDir = path.join(tmp, "run-out");
    const { state } = createRun({
      repoRoot: REPO_ROOT,
      repoDir: targetRepo,
      order: "astra,neon",
      modelsConfig,
      runDir,
      runId: "e2e-demo",
      quick: true,
      wantIssues: true,
      skipSelfTestCheck: true,
      skipLoginCheck: true,
    });

    const finalState = await executePipeline(state.run_dir, {
      repoRoot: REPO_ROOT,
      modelsConfig,
      translatorFn: async () => ({
        title: "ログイン処理におけるハードコードされた管理者パスワード",
        attacker: "未認証ユーザー",
        path: "login(user, pass)",
        missing_control: "安全なパスワードハッシュ検証の欠如",
        impact: "認証バイパス",
        fix: "ソルト付きハッシュでの検証へ変更",
        holds_if: "",
      }),
    });

    assert.equal(finalState.status, "completed_partial");
    assert.equal(finalState.summary_counts.findings, 1);
    assert.equal(finalState.summary_counts.categories, 1);
    assert.equal(finalState.summary_counts.exhausted, 0);
    assert.equal(finalState.unit_review_ledger.answered_by_provider.neon, 1);

    const statusText = formatStatus(state.run_dir);
    assert.match(statusText, /STATUS: completed_partial/);
    assert.match(statusText, /sao issues plan --run e2e-demo/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
