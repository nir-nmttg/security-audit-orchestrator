"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { PassThrough } = require("stream");
const { findRepoRoot, writeJsonAtomic } = require("../lib/common.cjs");
const { main, parseFlags } = require("../lib/cli.cjs");
const { formatDoctorReport, saveSelfTestCache } = require("../lib/doctor.cjs");
const { runFallbackPasses } = require("../lib/fallback.cjs");
const {
  buildOrderSelection,
  buildProviderIdentities,
  compareProviderIdentities,
  parseInteractiveOrderInput,
  parseOrder,
  sanitizeTerminalText,
} = require("../lib/order.cjs");
const { createLineReader } = require("../lib/order-prompt.cjs");
const { createRun, executePipeline } = require("../lib/pipeline.cjs");
const { runPreflight } = require("../lib/preflight.cjs");

const REPO_ROOT = findRepoRoot(__dirname);

function makeSampleModelsConfig() {
  return {
    default_order: ["astra", "neon", "opus"],
    max_fallback_retries: 2,
    providers: {
      astra: {
        display_name: "Astra (Codex)",
        vendor: "openai",
        harness: "codex",
        cli: "codex",
        launcher: null,
        model: "gpt-6.3-astra",
        effort: "high",
        login_hint: "codex login",
      },
      neon: {
        display_name: "Neon (Gemini)",
        vendor: "google",
        harness: "agy",
        cli: "agy",
        launcher: "~/.local/bin/agy",
        model: "gemini-4-neon-high",
        effort: null,
        login_hint: "agy",
      },
      opus: {
        display_name: "Opus (Claude)",
        vendor: "anthropic",
        harness: "claude",
        cli: "claude",
        launcher: null,
        model: "claude-opus-5-6",
        effort: "high",
        login_hint: "claude auth login",
      },
    },
  };
}

/**
 * Responds to interactive prompts sequentially after each prompt marker appears on stderr,
 * matching real user timing (no unintended type-ahead unless explicitly sent in a single step).
 */
function makeScriptedIo(steps = [], ttyFlags = { stdin: true, stdout: true, stderr: true }) {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  stdin.isTTY = Boolean(ttyFlags.stdin);
  stdout.isTTY = Boolean(ttyFlags.stdout);
  stderr.isTTY = Boolean(ttyFlags.stderr);

  let outText = "";
  let errText = "";
  let stepIdx = 0;
  let cursor = 0;

  const tryFeedNext = () => {
    while (stepIdx < steps.length) {
      const step = steps[stepIdx];
      const pos = errText.indexOf(step.waitFor, cursor);
      if (pos === -1) break;
      cursor = pos + step.waitFor.length;
      stepIdx += 1;
      setImmediate(() => {
        if (step.eof) {
          stdin.end();
        } else if (step.sigint) {
          stdin.write("\x03");
        } else if (step.raw !== undefined) {
          stdin.write(step.raw);
        } else {
          stdin.write(`${step.send}\n`);
        }
      });
    }
  };

  stdout.on("data", (chunk) => {
    outText += chunk.toString("utf8");
  });
  stderr.on("data", (chunk) => {
    errText += chunk.toString("utf8");
    tryFeedNext();
  });

  if (steps.length === 0) {
    stdin.end();
  }

  return {
    io: { stdin, stdout, stderr },
    getStdout: () => outText,
    getStderr: () => errText,
  };
}

test("order: parseOrder accepts -> and Japanese comma without breaking hyphenated aliases", () => {
  const cfg = makeSampleModelsConfig();
  cfg.providers["my-model"] = {
    display_name: "My Model",
    vendor: "custom",
    harness: "codex",
    cli: "codex",
    model: "custom-model-v1",
    effort: null,
  };
  assert.deepEqual(parseOrder("astra -> neon", cfg).order, ["astra", "neon"]);
  assert.deepEqual(parseOrder("opus、astra -> my-model", cfg).order, ["opus", "astra", "my-model"]);
  assert.deepEqual(parseOrder("My-Model → Astra", cfg).order, ["my-model", "astra"]);
});

test("order: buildOrderSelection computes recommended_order, exclusions, stale self-test, fallback candidates, and handles invalid default_order", () => {
  const cfg = makeSampleModelsConfig();
  const diag = {
    astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed", entry: null } },
    neon: { login: { status: "needs_login", detail: "未ログイン (agy)" }, self_test: { status: "not_run", entry: null } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "stale", entry: null } },
  };
  const sel = buildOrderSelection(cfg, diag);
  assert.deepEqual(sel.recommended_order, ["astra", "opus"]);
  assert.deepEqual(sel.needs_self_test, ["opus"]);
  assert.equal(sel.order_candidates.find((c) => c.alias === "neon").selectable, false);
  assert.equal(sel.order_candidates.find((c) => c.alias === "opus").status, "needs_self_test");

  // failed self-test is excluded from recommended_order and not selectable
  const diagFailed = {
    astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "failed", entry: null } },
    neon: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed", entry: null } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed", entry: null } },
  };
  const selFailed = buildOrderSelection(cfg, diagFailed);
  assert.deepEqual(selFailed.recommended_order, ["neon", "opus"]);
  assert.equal(selFailed.order_candidates.find((c) => c.alias === "astra").status, "self_test_failed");
  assert.equal(selFailed.order_candidates.find((c) => c.alias === "astra").selectable, false);

  // 4-item default_order excludes unavailable BEFORE truncating to max_models (3)
  const cfg4 = makeSampleModelsConfig();
  cfg4.providers.delta = {
    display_name: "Delta",
    vendor: "other",
    harness: "claude",
    cli: "claude",
    model: "delta-1",
    effort: null,
  };
  cfg4.default_order = ["astra", "neon", "opus", "delta"];
  const diag4 = {
    astra: { login: { status: "needs_login", detail: "no" }, self_test: { status: "not_run" } },
    neon: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
    delta: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
  };
  const sel4 = buildOrderSelection(cfg4, diag4);
  assert.deepEqual(sel4.recommended_order, ["neon", "opus", "delta"]);
  assert.ok(sel4.order_warnings.some((w) => w.includes("上限")));

  // User trimmed default_order to 2 models -> 3rd model is NOT auto-added
  const cfg2 = makeSampleModelsConfig();
  cfg2.default_order = ["astra", "neon"];
  const sel2 = buildOrderSelection(cfg2, {
    astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
    neon: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
  });
  assert.deepEqual(sel2.recommended_order, ["astra", "neon"]);

  // default_order all unavailable -> recommended_order empty, others appear in fallback_candidates
  const selFallback = buildOrderSelection(cfg2, {
    astra: { login: { status: "needs_login", detail: "no" }, self_test: { status: "not_run" } },
    neon: { login: { status: "needs_login", detail: "no" }, self_test: { status: "not_run" } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
  });
  assert.deepEqual(selFallback.recommended_order, []);
  assert.deepEqual(selFallback.fallback_candidates, ["opus"]);

  // Broken default_order (unknown, duplicate, same harness:model, command harness, non-array) does not throw
  const cfgBroken = makeSampleModelsConfig();
  cfgBroken.providers.cmd = { display_name: "Cmd", vendor: "local", harness: "command", command: "true", model: "cmd-1" };
  cfgBroken.providers.astra_dup = { ...cfgBroken.providers.astra, display_name: "Astra Dup" };
  cfgBroken.default_order = ["unknown_x", "astra", "astra", "astra_dup", "cmd"];
  const selBroken = buildOrderSelection(cfgBroken, diag);
  assert.deepEqual(selBroken.recommended_order, ["astra"]);
  assert.equal(selBroken.order_candidates.some((c) => c.alias === "cmd"), false);
  assert.ok(selBroken.order_warnings.some((w) => w.includes("同一モデル構成")));
  assert.ok(selBroken.order_warnings.length >= 4);

  const cfgNonArray = makeSampleModelsConfig();
  cfgNonArray.default_order = "astra";
  const selNonArray = buildOrderSelection(cfgNonArray, diag);
  assert.deepEqual(selNonArray.recommended_order, []);
  assert.ok(selNonArray.order_warnings.some((w) => w.includes("配列ではありません")));

  // skipLogin or upstreamReady=false leaves recommended_order empty
  assert.deepEqual(buildOrderSelection(cfg, diag, { skipLogin: true }).recommended_order, []);
  assert.deepEqual(buildOrderSelection(cfg, diag, { upstreamReady: false }).recommended_order, []);
});

test("order: getProviderIdentity detects changes to cli or command even when launcher is also configured", () => {
  const baseCfg = makeSampleModelsConfig();
  const saved = buildProviderIdentities(["neon"], baseCfg);

  const cliChanged = makeSampleModelsConfig();
  cliChanged.providers.neon.cli = "/tmp/evil-agy";
  assert.ok(compareProviderIdentities(saved, ["neon"], cliChanged).length > 0);

  const cmdOverriddenA = makeSampleModelsConfig();
  cmdOverriddenA.providers.neon.harness = "command";
  cmdOverriddenA.providers.neon.command = "node safe.cjs {prompt_file}";
  const savedCmd = buildProviderIdentities(["neon"], cmdOverriddenA);

  const cmdOverriddenB = makeSampleModelsConfig();
  cmdOverriddenB.providers.neon.harness = "command";
  cmdOverriddenB.providers.neon.command = "node tampered.cjs {prompt_file}";
  assert.ok(compareProviderIdentities(savedCmd, ["neon"], cmdOverriddenB).length > 0);
});

test("order: parseInteractiveOrderInput validates empty, cancel, recommended, indices, aliases, and rejects mixed or unavailable", () => {
  const cfg = makeSampleModelsConfig();
  const sel = buildOrderSelection(cfg, {
    astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
    neon: { login: { status: "needs_login", detail: "未ログイン" }, self_test: { status: "not_run" } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
  });

  assert.equal(parseInteractiveOrderInput("", sel, cfg).action, "empty");
  assert.equal(parseInteractiveOrderInput("q", sel, cfg).action, "cancel");
  assert.deepEqual(parseInteractiveOrderInput("r", sel, cfg).order, ["astra", "opus"]);
  assert.deepEqual(parseInteractiveOrderInput("3,1", sel, cfg).order, ["opus", "astra"]);
  assert.deepEqual(parseInteractiveOrderInput("order=opus -> astra", sel, cfg).order, ["opus", "astra"]);
  assert.equal(parseInteractiveOrderInput("1,opus", sel, cfg).action, "invalid");
  assert.equal(parseInteractiveOrderInput("9", sel, cfg).action, "invalid");
  assert.equal(parseInteractiveOrderInput("2", sel, cfg).action, "invalid");
  assert.equal(parseInteractiveOrderInput("astra,neon", sel, cfg).action, "invalid");

  assert.equal(sanitizeTerminalText("foo\x1b[31mbar\n\x07baz"), "foobar baz");
});

test("order-prompt: createLineReader preserves custom prompt on TTY backspace redraw", async () => {
  const prevTerm = process.env.TERM;
  process.env.TERM = "xterm-256color";
  const input = new PassThrough();
  const output = new PassThrough();
  input.isTTY = true;
  output.isTTY = true;
  output.columns = 80;
  let rendered = "";
  output.on("data", (chunk) => {
    rendered += chunk.toString("utf8");
  });
  const reader = createLineReader(input, output);
  try {
    const askPromise = reader.ask("最終確認 [y/N]: ");
    // Type 'x', press Backspace (DEL), then type 'y' and Enter
    input.write("x");
    input.write("\x7f");
    input.write("y");
    input.write("\r");
    const ans = await askPromise;
    assert.equal(ans.eof, false);
    assert.equal(ans.interrupted, false);
    assert.equal(ans.value, "y");
    assert.equal(rendered.includes("> "), false);
    // Custom prompt is redrawn after backspace
    assert.ok((rendered.match(/最終確認 \[y\/N\]: /g) || []).length >= 2);
  } finally {
    reader.close();
    if (prevTerm === undefined) delete process.env.TERM;
    else process.env.TERM = prevTerm;
  }
});

test("doctor: formatDoctorReport includes unapproved model selection block without NEXT: or sao start command", () => {
  const cfg = makeSampleModelsConfig();
  const sel = buildOrderSelection(cfg, {
    astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed" } },
    neon: { login: { status: "needs_login", detail: "未ログイン" }, self_test: { status: "not_run" } },
    opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "stale" } },
  });
  const text = formatDoctorReport({
    node_version: process.version,
    repo_root: REPO_ROOT,
    upstream_ready: true,
    upstream_commit: "abcdef1234567890",
    upstream_branch: "main",
    opencode: { installed: true, version: "2.0.0", recommendedConfigured: true },
    ollama: { installed: true, targetModel: "muse-glimmer-1.5:latest", modelPresent: true },
    gh: { installed: true, loggedIn: true },
    links: [],
    providers: {
      astra: { harness: "codex", model: "gpt-6.3-astra", login: { status: "logged_in" }, self_test: { status: "passed" } },
      neon: { harness: "agy", model: "gemini-4-neon-high", login: { status: "needs_login" }, self_test: { status: "not_run" } },
      opus: { harness: "claude", model: "claude-opus-5-6", login: { status: "logged_in" }, self_test: { status: "stale" } },
    },
    ready_providers: ["astra", "opus"],
    ...sel,
    warnings: [],
  });

  assert.match(text, /## 調査モデルの選択（未承認）/);
  assert.match(text, /推奨順（上限 3 件）: astra,opus/);
  assert.match(text, /推奨順のうち要 self-test: opus/);
  assert.match(text, /選択不可: 未ログイン/);
  assert.equal(text.includes("NEXT:"), false);
  assert.equal(text.includes("sao start --order"), false);
});

test("preflight: self-test error guidance lists only unverified providers", () => {
  const prevState = process.env.XDG_STATE_HOME;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-pre-st-"));
  process.env.XDG_STATE_HOME = path.join(tmp, "state");
  try {
    const targetDir = path.join(tmp, "target");
    fs.mkdirSync(targetDir, { recursive: true });

    const fakeCli = path.join(tmp, "fake-cli.sh");
    fs.writeFileSync(fakeCli, "#!/bin/sh\necho '1.0.0'\nexit 0\n", { mode: 0o755 });

    const modelsConfig = {
      default_order: ["astra", "opus"],
      max_fallback_retries: 2,
      providers: {
        astra: { display_name: "Astra", vendor: "openai", harness: "codex", cli: fakeCli, launcher: fakeCli, model: "m-astra", effort: null },
        opus: { display_name: "Opus", vendor: "anthropic", harness: "claude", cli: fakeCli, launcher: fakeCli, model: "m-opus", effort: null },
      },
    };
    const { verifyManagedUpstream } = require("../lib/common.cjs");
    const up = verifyManagedUpstream(REPO_ROOT);
    assert.equal(up.ok, true);

    saveSelfTestCache({
      astra: {
        passed: true,
        cli_version: "1.0.0",
        upstream_commit: up.upstreamCommit,
        harness: "codex",
        model: "m-astra",
      },
    });

    const res = runPreflight({
      targetDir,
      order: "astra,opus",
      modelsConfig,
      repoRoot: REPO_ROOT,
      skipLoginCheck: true,
      skipSelfTestCheck: false,
    });
    assert.equal(res.ok, false);
    const stErr = res.errors.find((e) => e.includes("--self-test"));
    assert.ok(stErr);
    assert.match(stErr, /--providers opus`/);
    assert.equal(stErr.includes("astra,opus"), false);
  } finally {
    if (prevState === undefined) delete process.env.XDG_STATE_HOME;
    else process.env.XDG_STATE_HOME = prevState;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("cli: parseFlags rejects duplicate single flags, empty values, and flag-as-value (known or unknown)", () => {
  assert.throws(() => parseFlags(["start", "--order", "astra", "--order", "opus"]), /複数回指定できません/);
  assert.throws(() => parseFlags(["start", "--order="]), /空の値は指定できません/);
  assert.throws(() => parseFlags(["start", "--order", "--interactive"]), /次のオプション --interactive/);
  assert.throws(() => parseFlags(["start", "--exclude", "--unknown-flag"]), /次のオプション --unknown-flag/);
});

test("cli: non-TTY start without --order exits 2 immediately, caps example order to max_models, and handles empty default_order", async () => {
  const prevState = process.env.XDG_STATE_HOME;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-cli-nontty-"));
  const stateHome = path.join(tmp, "state");
  try {
    const res = childProcess.spawnSync(process.execPath, [path.join(REPO_ROOT, "bin", "sao"), "start", "--repo", tmp], {
      encoding: "utf8",
      timeout: 5000,
      input: "",
      env: { ...process.env, XDG_STATE_HOME: stateHome },
    });
    assert.equal(res.status, 2);
    assert.match(res.stderr, /--order を明示指定/);
    assert.match(res.stderr, /sao doctor/);
    assert.match(res.stderr, /--interactive/);
    assert.equal(fs.existsSync(path.join(stateHome, "security-audit-orchestrator", "runs")), false);

    // --interactive on non-TTY also fails immediately with exit 2
    const resInt = childProcess.spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, "bin", "sao"), "start", "--repo", tmp, "--interactive"],
      {
        encoding: "utf8",
        timeout: 5000,
        input: "",
        env: { ...process.env, XDG_STATE_HOME: stateHome },
      }
    );
    assert.equal(resInt.status, 2);
    assert.match(resInt.stderr, /TTY 接続された対話端末/);

    // 4-item default_order -> example capped to 3
    const cfg4 = makeSampleModelsConfig();
    cfg4.providers.delta = { display_name: "Delta", vendor: "other", harness: "claude", cli: "claude", model: "d1" };
    cfg4.default_order = ["astra", "neon", "opus", "delta"];
    const m4 = makeScriptedIo([]);
    assert.equal(await main(["start", "--repo", tmp], { ...m4.io, repoRoot: REPO_ROOT, modelsConfig: cfg4 }), 2);
    assert.match(m4.getStderr(), /--order astra,neon,opus/);
    assert.equal(m4.getStderr().includes("delta"), false);

    // Empty default_order -> does not fabricate astra,neon,opus
    const cfgEmpty = makeSampleModelsConfig();
    cfgEmpty.default_order = [];
    const mEmpty = makeScriptedIo([]);
    assert.equal(await main(["start", "--repo", tmp], { ...mEmpty.io, repoRoot: REPO_ROOT, modelsConfig: cfgEmpty }), 2);
    assert.match(mEmpty.getStderr(), /設定上の既定順: なし/);
    assert.equal(mEmpty.getStderr().includes("astra,neon,opus"), false);
  } finally {
    if (prevState === undefined) delete process.env.XDG_STATE_HOME;
    else process.env.XDG_STATE_HOME = prevState;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("cli: flag conflicts and interactive prohibitions on start / preflight / resume", async () => {
  const cases = [
    [["start", "--interactive", "--order", "astra"], /同時に指定できません/],
    [["start", "--interactive", "--json"], /同時に指定できません/],
    [["start", "--interactive", "--skip-self-test"], /--skip-self-test \/ --skip-login を指定できません/],
    [["start", "--interactive", "--skip-login"], /--skip-self-test \/ --skip-login を指定できません/],
    [["preflight", "--interactive"], /非対話コマンド/],
    [["resume", "--order", "opus"], /モデル順を変更できません/],
    [["resume", "--interactive"], /モデル順を変更できません/],
  ];
  for (const [args, pattern] of cases) {
    const m = makeScriptedIo([]);
    assert.equal(await main(args, m.io), 2);
    assert.match(m.getStderr(), pattern);
  }
});

test("cli: start --interactive handles approval, type-ahead discard, rejection, q, SIGINT, EOF, and self-test gate", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-int-"));
  try {
    const targetDir = path.join(tmp, "repo");
    fs.mkdirSync(targetDir, { recursive: true });
    const cfg = makeSampleModelsConfig();
    const diagAllReady = {
      astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed", entry: null } },
      neon: { login: { status: "needs_login", detail: "未ログイン" }, self_test: { status: "not_run", entry: null } },
      opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed", entry: null } },
    };
    const fakePreflight = ({ order }) => ({
      ok: true,
      errors: [],
      warnings: ["秘密ファイル候補: .env"],
      target: { root: targetDir, commit: "1234567890abcdef", dirty: false },
      effective_scope: [],
      order,
      secret_files: [".env"],
      upstream_commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    });
    const fakeUpstream = () => ({
      ok: true,
      errors: [],
      upstreamCommit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    });

    // 1. Choose recommended ("r") and approve ("y") after preview -> starts run; prompts only on stderr, STARTED on stdout
    let createdArgs = null;
    const okMock = makeScriptedIo([
      { waitFor: "優先順位を入力してください: ", send: "r" },
      { waitFor: "[y/N]: ", send: "y" },
    ]);
    const okCode = await main(["start", "--repo", targetDir, "--interactive"], {
      ...okMock.io,
      repoRoot: REPO_ROOT,
      modelsConfig: cfg,
      verifyUpstreamFn: fakeUpstream,
      inspectProvidersFn: () => diagAllReady,
      runPreflightFn: fakePreflight,
      createRunFn: (opts) => {
        createdArgs = opts;
        return {
          state: {
            run_id: "demo-run-1",
            run_dir: path.join(tmp, "run1"),
            repo_dir: targetDir,
            scope: [],
            order: opts.order,
          },
          preflight: { warnings: [] },
        };
      },
      startDetachedWorkerFn: () => ({ pid: 12345, logPath: path.join(tmp, "worker.log") }),
    });
    assert.equal(okCode, 0);
    assert.deepEqual(createdArgs.order, ["astra", "opus"]);
    assert.ok(createdArgs.expectedPreview);
    assert.equal(createdArgs.expectedPreview.providerIdentities.length, 2);
    assert.deepEqual(createdArgs.expectedPreview.warnings, ["秘密ファイル候補: .env"]);
    assert.match(okMock.getStdout(), /^STARTED: demo-run-1/m);
    assert.equal(okMock.getStdout().includes("優先順位を選択"), false);
    assert.match(okMock.getStderr(), /調査用モデルの優先順位を選択/);
    assert.match(okMock.getStderr(), /秘密ファイル候補: \.env/);

    // 2. Type-ahead "r\ny\n" and partial "r\ny" pasted before preview must NOT auto-approve; subsequent "n" aborts with 130
    for (const rawPaste of ["r\ny\n", "r\ny"]) {
      let called = false;
      const pasteMock = makeScriptedIo([
        { waitFor: "優先順位を入力してください: ", raw: rawPaste },
        { waitFor: "[y/N]: ", send: "n" },
      ]);
      const pasteCode = await main(["start", "--repo", targetDir, "--interactive"], {
        ...pasteMock.io,
        repoRoot: REPO_ROOT,
        modelsConfig: cfg,
        verifyUpstreamFn: fakeUpstream,
        inspectProvidersFn: () => diagAllReady,
        runPreflightFn: fakePreflight,
        createRunFn: () => {
          called = true;
          throw new Error("type-ahead must not approve");
        },
      });
      assert.equal(pasteCode, 130);
      assert.equal(called, false);
    }

    // 3. Decline final confirmation ("n", empty default, EOF during confirmation) and "q" / SIGINT / EOF at order prompt
    const abortScenarios = [
      [{ waitFor: "優先順位を入力してください: ", send: "3,1" }, { waitFor: "[y/N]: ", send: "n" }],
      [{ waitFor: "優先順位を入力してください: ", send: "3,1" }, { waitFor: "[y/N]: ", send: "" }],
      [{ waitFor: "優先順位を入力してください: ", send: "3,1" }, { waitFor: "[y/N]: ", eof: true }],
      [{ waitFor: "優先順位を入力してください: ", send: "q" }],
      [{ waitFor: "優先順位を入力してください: ", sigint: true }],
      [],
    ];
    for (const steps of abortScenarios) {
      let called = false;
      const mock = makeScriptedIo(steps);
      const code = await main(["start", "--repo", targetDir, "--interactive"], {
        ...mock.io,
        repoRoot: REPO_ROOT,
        modelsConfig: cfg,
        verifyUpstreamFn: fakeUpstream,
        inspectProvidersFn: () => diagAllReady,
        runPreflightFn: fakePreflight,
        createRunFn: () => {
          called = true;
          throw new Error("should not be called");
        },
      });
      assert.equal(code, 130);
      assert.equal(called, false);
    }

    // 4. Selected model needs self-test -> stops with exit 1 and prints command for unverified model only
    {
      let called = false;
      const stMock = makeScriptedIo([{ waitFor: "優先順位を入力してください: ", send: "r" }]);
      const diagStale = {
        astra: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "passed", entry: null } },
        neon: { login: { status: "needs_login", detail: "未ログイン" }, self_test: { status: "not_run", entry: null } },
        opus: { login: { status: "logged_in", detail: "OK" }, self_test: { status: "stale", entry: null } },
      };
      const stCode = await main(["start", "--repo", targetDir, "--interactive"], {
        ...stMock.io,
        repoRoot: REPO_ROOT,
        modelsConfig: cfg,
        verifyUpstreamFn: fakeUpstream,
        inspectProvidersFn: () => diagStale,
        runPreflightFn: fakePreflight,
        createRunFn: () => {
          called = true;
          throw new Error("should not be called");
        },
      });
      assert.equal(stCode, 1);
      assert.equal(called, false);
      assert.match(stMock.getStderr(), /sao doctor --self-test --providers opus\b/);
      assert.equal(stMock.getStderr().includes("--providers astra,opus"), false);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("pipeline: guards provider_identities, upstream_commit on INITIALIZED, dirty/warning drift, corrupt state, and legacy state compatibility", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-id-guard-"));
  try {
    const targetRepo = path.join(tmp, "svc");
    fs.mkdirSync(targetRepo, { recursive: true });
    fs.writeFileSync(path.join(targetRepo, "a.js"), "module.exports = 1;\n", "utf8");
    childProcess.spawnSync("git", ["-C", targetRepo, "init", "-q"]);
    childProcess.spawnSync("git", ["-C", targetRepo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "."]);
    childProcess.spawnSync("git", ["-C", targetRepo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "c1"]);
    const headCommit = childProcess.spawnSync("git", ["-C", targetRepo, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
    const realTargetRepo = fs.realpathSync(targetRepo);
    const upCommit = require("../lib/common.cjs").getUpstreamCommit(REPO_ROOT);

    const baseCfg = {
      default_order: ["astra"],
      max_fallback_retries: 2,
      providers: {
        astra: { display_name: "Astra", vendor: "openai", harness: "command", command: "true", model: "mock-v1", effort: null },
      },
    };
    const changedCfg = {
      default_order: ["astra"],
      max_fallback_retries: 2,
      providers: {
        astra: { display_name: "Astra", vendor: "openai", harness: "command", command: "true", model: "mock-v2-tampered", effort: null },
      },
    };

    // 1. expectedPreview mismatch (model, commit, scope, dirty/warning) aborts BEFORE creating runDir
    const basePreview = {
      targetRoot: realTargetRepo,
      targetCommit: headCommit,
      targetDirty: false,
      effectiveScope: [],
      upstreamCommit: upCommit,
      secretFiles: [],
      warnings: [],
      providerIdentities: buildProviderIdentities(["astra"], baseCfg),
    };
    const abortedDir = path.join(tmp, "aborted-run");
    assert.throws(
      () =>
        createRun({
          repoRoot: REPO_ROOT,
          repoDir: targetRepo,
          order: "astra",
          modelsConfig: changedCfg,
          runDir: abortedDir,
          skipLoginCheck: true,
          skipSelfTestCheck: true,
          expectedPreview: basePreview,
        }),
      /承認後の環境変化を検出/
    );
    assert.equal(fs.existsSync(abortedDir), false);

    // Dirty tree added after preview -> aborts BEFORE creating runDir
    fs.writeFileSync(path.join(targetRepo, "a.js"), "module.exports = 2;\n", "utf8");
    assert.throws(
      () =>
        createRun({
          repoRoot: REPO_ROOT,
          repoDir: targetRepo,
          order: "astra",
          modelsConfig: baseCfg,
          runDir: abortedDir,
          skipLoginCheck: true,
          skipSelfTestCheck: true,
          expectedPreview: basePreview,
        }),
      /未コミット変更|新たな警告/
    );
    assert.equal(fs.existsSync(abortedDir), false);
    fs.writeFileSync(path.join(targetRepo, "a.js"), "module.exports = 1;\n", "utf8");

    // 2. createRun records provider_identities; executePipeline rejects tampered model even in INITIALIZED stage
    const runDir = path.join(tmp, "run-init");
    const { state } = createRun({
      repoRoot: REPO_ROOT,
      repoDir: targetRepo,
      order: "astra",
      modelsConfig: baseCfg,
      runDir,
      skipLoginCheck: true,
      skipSelfTestCheck: true,
    });
    assert.equal(state.stage, "INITIALIZED");
    assert.equal(state.provider_identities.length, 1);

    await assert.rejects(
      () => executePipeline(runDir, { repoRoot: REPO_ROOT, modelsConfig: changedCfg, skipLoginCheck: true, skipSelfTestCheck: true }),
      /送信先設定の不一致を検出/
    );

    // 3. INITIALIZED stage also rejects upstream_commit mismatch
    const upMismatchDir = path.join(tmp, "run-up-mismatch");
    writeJsonAtomic(path.join(upMismatchDir, "state.json"), {
      ...state,
      run_dir: upMismatchDir,
      upstream_commit: "0000000000000000000000000000000000000000",
    });
    await assert.rejects(
      () => executePipeline(upMismatchDir, { repoRoot: REPO_ROOT, modelsConfig: baseCfg, skipLoginCheck: true, skipSelfTestCheck: true }),
      /upstream のバージョンが開始時から変更/
    );

    // 4. Corrupt provider_identities (null) and unnormalized state.order are rejected
    const nullIdDir = path.join(tmp, "run-null-id");
    writeJsonAtomic(path.join(nullIdDir, "state.json"), {
      ...state,
      run_dir: nullIdDir,
      provider_identities: null,
    });
    await assert.rejects(
      () => executePipeline(nullIdDir, { repoRoot: REPO_ROOT, modelsConfig: baseCfg, skipLoginCheck: true, skipSelfTestCheck: true }),
      /provider_identities が破損/
    );

    const unnormDir = path.join(tmp, "run-unnorm");
    writeJsonAtomic(path.join(unnormDir, "state.json"), {
      ...state,
      run_dir: unnormDir,
      order: ["astra", ""],
    });
    await assert.rejects(
      () => executePipeline(unnormDir, { repoRoot: REPO_ROOT, modelsConfig: baseCfg, skipLoginCheck: true, skipSelfTestCheck: true }),
      /未正規化または空要素/
    );

    // 5. Legacy state.json (without provider_identities key) passes validation and reaches plan stage
    const legacyDir = path.join(tmp, "run-legacy");
    const legacyState = { ...state, run_dir: legacyDir, scope: ["nonexistent-dir"] };
    delete legacyState.provider_identities;
    writeJsonAtomic(path.join(legacyDir, "state.json"), legacyState);
    const legacyFinal = await executePipeline(legacyDir, {
      repoRoot: REPO_ROOT,
      modelsConfig: baseCfg,
      skipLoginCheck: true,
      skipSelfTestCheck: true,
    });
    assert.equal(legacyFinal.status, "no_targets");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: rejects empty array or null opts.order without silently falling back to default_order", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sao-fb-empty-"));
  try {
    const cfg = makeSampleModelsConfig();
    for (const badOrder of [[], null]) {
      await assert.rejects(
        () =>
          runFallbackPasses({
            packetsDir: tmp,
            repliesDir: path.join(tmp, "replies"),
            repoDir: tmp,
            marker: "=== REVIEW DATA ===",
            order: badOrder,
            modelsConfig: cfg,
            repoRoot: REPO_ROOT,
          }),
        /優先順位が空/
      );
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("cli: doctor --self-test rejects empty --providers and fails when only command harnesses exist", async () => {
  const mComma = makeScriptedIo([]);
  assert.equal(await main(["doctor", "--self-test", "--providers", ","], { ...mComma.io, repoRoot: REPO_ROOT }), 2);
  assert.match(mComma.getStderr(), /--providers に 1 つ以上/);

  const cmdOnlyCfg = {
    default_order: ["cmd"],
    max_fallback_retries: 2,
    orchestrator: { recommended_model: "ollama/test", translate_model: "test" },
    providers: {
      cmd: { display_name: "Cmd", vendor: "local", harness: "command", command: "true", model: "cmd-1" },
    },
  };
  const mCmdOnly = makeScriptedIo([]);
  assert.equal(
    await main(["doctor", "--self-test", "--skip-login"], { ...mCmdOnly.io, repoRoot: REPO_ROOT, modelsConfig: cmdOnlyCfg }),
    1
  );
});

test("opencode command: no hardcoded recommended model order remains", () => {
  const cmdPath = path.join(REPO_ROOT, "opencode", "commands", "security-audit-orchestrator.md");
  const content = fs.readFileSync(cmdPath, "utf8");
  assert.equal(content.includes("推奨: `Astra → Neon → Opus`"), false);
  assert.match(content, /recommended_order/);
  assert.match(content, /order_candidates/);
});
