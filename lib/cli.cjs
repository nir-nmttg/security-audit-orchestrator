"use strict";

const childProcess = require("child_process");
const path = require("path");
const { findRepoRoot, loadConfig, readJsonFile, resolveMaxModels } = require("./common.cjs");
const { formatDoctorReport, runDoctor } = require("./doctor.cjs");
const { createIssues, formatIssuePlan, planIssues } = require("./issues.cjs");
const { normalizeDefaultOrder } = require("./order.cjs");
const { canRunInteractive, promptInteractiveStart } = require("./order-prompt.cjs");
const {
  createRun,
  executePipeline,
  formatStatus,
  resolveRunDir,
  startDetachedWorker,
} = require("./pipeline.cjs");
const { runPreflight } = require("./preflight.cjs");
const { generateJapaneseReport } = require("./report.cjs");

const BOOLEAN_FLAGS = new Set([
  "self-test",
  "check",
  "json",
  "want-issues",
  "quick",
  "foreground",
  "interactive",
  "skip-self-test",
  "skip-login",
  "skip-translate",
  "accept-symlinks",
  "help",
]);

const VALUE_FLAGS = new Set([
  "providers",
  "repo",
  "order",
  "run",
  "run-dir",
  "confirm-token",
  "scope",
  "exclude",
]);

const MULTI_FLAGS = new Set(["scope", "exclude"]);

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h") {
      flags.help = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      const key = eqIdx !== -1 ? arg.slice(2, eqIdx) : arg.slice(2);
      const inlineVal = eqIdx !== -1 ? arg.slice(eqIdx + 1) : null;

      if (BOOLEAN_FLAGS.has(key)) {
        if (inlineVal !== null) throw new Error(`--${key} は値を取りません`);
        flags[key] = true;
      } else if (VALUE_FLAGS.has(key)) {
        let val = inlineVal;
        if (val === null) {
          if (i + 1 >= argv.length) throw new Error(`--${key} に値が必要です`);
          const nextArg = argv[i + 1];
          if (nextArg === "-h" || nextArg.startsWith("--")) {
            throw new Error(`--${key} に値が必要です（次のオプション ${nextArg} が続いています。ハイフン始まりの値は --${key}=... 形式で指定してください）`);
          }
          val = nextArg;
          i += 1;
        }
        if (String(val).trim() === "") {
          throw new Error(`--${key} に空の値は指定できません`);
        }
        if (MULTI_FLAGS.has(key)) {
          if (!flags[key]) flags[key] = [];
          flags[key].push(val);
        } else {
          if (Object.prototype.hasOwnProperty.call(flags, key)) {
            throw new Error(`--${key} は複数回指定できません`);
          }
          flags[key] = val;
        }
      } else {
        throw new Error(`不明なオプションです: --${key}`);
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function printUsage(stdout = process.stdout) {
  stdout.write(
    [
      "使い方: sao <サブコマンド> [オプション]",
      "",
      "サブコマンド:",
      "  sync-upstream [--check]",
      "      Cloudflare security-audit-skill を最新版（main）へ更新・確認する",
      "  doctor [--self-test] [--providers astra,neon,opus] [--json]",
      "      環境・CLI認証・リンク・--self-test・推奨モデル順を診断する",
      "  preflight --repo <dir> --order <a,b,c> [--scope <path>] [--skip-self-test] [--json]",
      "      監査前の前提・優先順位・秘密ファイル混入を検査する",
      "  start --repo <dir> (--order <a,b,c> | --interactive) [--want-issues] [--quick] [--scope <path>] [--exclude <path>] [--skip-translate] [--foreground]",
      "      セキュリティ監査を開始する（既定はバックグラウンド実行。--interactive は TTY でモデル順を対話選択）",
      "  status [--run <run-id|dir>]",
      "      進行状況・モデル別内訳・次の操作（NEXT）を簡潔に表示する",
      "  resume [--run <run-id|dir>] [--foreground]",
      "      中断または未完了の監査を途中から再開する",
      "  report [--run <run-id|dir>] [--skip-translate]",
      "      日本語サマリとカテゴリ別 Markdown を再生成・検証する",
      "  issues plan [--run <run-id|dir>] [--repo <owner/name>]",
      "      Issue 作成計画（dry-run）と承認トークンを表示する",
      "  issues create [--run <run-id|dir>] --confirm-token <token> [--repo <owner/name>]",
      "      承認トークン確認後に非公開リポジトリへ Issue を作成する",
      "  version",
      "      バージョンを表示する",
      "",
    ].join("\n")
  );
}

function getConfiguredDefaultOrderHint(repoRoot, modelsConfigOverride = null) {
  try {
    const modelsConfig = modelsConfigOverride || loadConfig("models", repoRoot);
    const maxModels = resolveMaxModels(modelsConfig);
    const { defaultOrder } = normalizeDefaultOrder(modelsConfig);
    if (defaultOrder.length > 0) {
      const capped = defaultOrder.slice(0, maxModels).join(",");
      return {
        exampleOrder: capped,
        defaultLine: `設定上の既定順（上限 ${maxModels} 件）: ${capped}`,
      };
    }
    return {
      exampleOrder: null,
      defaultLine: "設定上の既定順: なし（`sao doctor` で利用可能なモデルを確認してください）",
    };
  } catch {
    return {
      exampleOrder: null,
      defaultLine: "設定上の既定順: 読み込み失敗（`sao doctor` で設定を確認してください）",
    };
  }
}

function exitCodeForState(state) {
  if (!state) return 1;
  if (state.status === "completed" || state.status === "completed_partial" || state.status === "no_targets") return 0;
  if (state.status === "interrupted") return 130;
  return 1;
}

async function main(argv, ioOpts = {}) {
  const io = {
    stdin: ioOpts.stdin || process.stdin,
    stdout: ioOpts.stdout || process.stdout,
    stderr: ioOpts.stderr || process.stderr,
  };
  const { positionals, flags } = parseFlags(argv);
  const cmd = positionals[0];
  if (!cmd || flags.help) {
    printUsage(io.stdout);
    return 0;
  }

  const repoRoot = ioOpts.repoRoot || findRepoRoot();

  if (cmd === "version") {
    const pkg = readJsonFile(path.join(repoRoot, "package.json"));
    io.stdout.write(`sao ${pkg.version}\n`);
    return 0;
  }

  if (cmd === "sync-upstream") {
    const syncScript = path.join(repoRoot, "scripts", "sync-upstream.sh");
    const args = flags.check ? [syncScript, "--check"] : [syncScript];
    const res = childProcess.spawnSync("bash", args, { stdio: "inherit" });
    return res.status === null ? 1 : res.status;
  }

  if (cmd === "doctor") {
    let onlyProviders = null;
    if (flags.providers !== undefined) {
      onlyProviders = String(flags.providers).split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (onlyProviders.length === 0) {
        io.stderr.write("エラー: --providers に 1 つ以上のモデルエイリアスを指定してください\n");
        return 2;
      }
    }
    const report = runDoctor({
      repoRoot,
      modelsConfig: ioOpts.modelsConfig,
      runSelfTest: Boolean(flags["self-test"]),
      onlyProviders,
      skipLogin: Boolean(flags["skip-login"]),
    });
    if (flags.json) {
      io.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      io.stdout.write(formatDoctorReport(report));
    }
    if (flags["self-test"]) {
      const checked = onlyProviders || Object.keys(report.providers).filter((a) => report.providers[a] && report.providers[a].harness !== "command");
      const allPassed = checked.length > 0 && checked.every((a) => report.providers[a] && report.providers[a].self_test.status === "passed");
      return allPassed ? 0 : 1;
    }
    return report.upstream_ready ? 0 : 1;
  }

  if (cmd === "preflight") {
    if (flags.interactive) {
      io.stderr.write("エラー: preflight は非対話コマンドです。対話的にモデル順を選ぶ場合は `sao start --interactive` を使用してください\n");
      return 2;
    }
    const res = runPreflight({
      targetDir: flags.repo || process.cwd(),
      order: flags.order,
      scope: flags.scope || [],
      repoRoot,
      skipSelfTestCheck: Boolean(flags["skip-self-test"]),
      skipLoginCheck: Boolean(flags["skip-login"]),
    });
    if (flags.json) {
      io.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      io.stdout.write(`PREFLIGHT: ${res.ok ? "OK" : "FAILED"}\n`);
      if (res.target) io.stdout.write(`TARGET: ${res.target.root} (${res.target.commit ? res.target.commit.slice(0, 12) : "nogit"})\n`);
      if (res.effective_scope && res.effective_scope.length) io.stdout.write(`SCOPE: ${res.effective_scope.join(", ")}\n`);
      if (res.order) io.stdout.write(`ORDER: ${res.order.join(" -> ")}\n`);
      for (const w of res.warnings) io.stdout.write(`WARNING: ${w}\n`);
      for (const e of res.errors) io.stdout.write(`ERROR: ${e}\n`);
    }
    return res.ok ? 0 : 1;
  }

  if (cmd === "start") {
    if (flags["skip-self-test"] || flags["skip-login"]) {
      io.stderr.write("エラー: start では --skip-self-test / --skip-login を指定できません。先に `sao doctor --self-test` を通過させてください\n");
      return 2;
    }
    if (flags.interactive && flags.order) {
      io.stderr.write("エラー: --interactive と --order は同時に指定できません\n");
      return 2;
    }
    if (flags.interactive && flags.json) {
      io.stderr.write("エラー: --interactive と --json は同時に指定できません\n");
      return 2;
    }

    let orderArg = flags.order;
    let expectedPreview = null;

    if (flags.interactive) {
      if (!canRunInteractive(io)) {
        io.stderr.write("エラー: --interactive は TTY 接続された対話端末でのみ利用できます。非対話環境では --order を明示指定してください\n");
        return 2;
      }
      const promptRes = await promptInteractiveStart({
        repoRoot,
        targetDir: flags.repo || process.cwd(),
        scope: flags.scope || [],
        modelsConfig: ioOpts.modelsConfig,
        io,
        inspectProvidersFn: ioOpts.inspectProvidersFn,
        runPreflightFn: ioOpts.runPreflightFn,
        verifyUpstreamFn: ioOpts.verifyUpstreamFn,
      });
      if (!promptRes.ok) {
        return promptRes.exitCode || 1;
      }
      orderArg = promptRes.order;
      expectedPreview = promptRes.expectedPreview || null;
    } else if (!orderArg) {
      const hint = getConfiguredDefaultOrderHint(repoRoot, ioOpts.modelsConfig);
      const exampleText = hint.exampleOrder ? `（例: --order ${hint.exampleOrder}）` : "";
      io.stderr.write(
        [
          `エラー: --order を明示指定してください${exampleText}`,
          `${hint.defaultLine}（この環境での推奨順は \`sao doctor\` で確認、対話選択は \`sao start --interactive\` を使用してください）`,
          "",
        ].join("\n")
      );
      return 2;
    }

    const createRunFn = ioOpts.createRunFn || createRun;
    const { state, preflight } = createRunFn({
      repoRoot,
      repoDir: flags.repo || process.cwd(),
      order: orderArg,
      modelsConfig: ioOpts.modelsConfig,
      expectedPreview,
      wantIssues: Boolean(flags["want-issues"]),
      quick: Boolean(flags.quick),
      scope: flags.scope || [],
      exclude: flags.exclude || [],
      symlinks: flags["accept-symlinks"] ? "accept" : "skip",
      skipTranslate: Boolean(flags["skip-translate"]),
    });
    for (const w of preflight.warnings) {
      io.stderr.write(`WARNING: ${w}\n`);
    }
    if (flags.foreground) {
      const finalState = await executePipeline(state.run_dir, { repoRoot, modelsConfig: ioOpts.modelsConfig, skipTranslate: Boolean(flags["skip-translate"]) });
      io.stdout.write(formatStatus(state.run_dir));
      return exitCodeForState(finalState);
    }
    const startWorkerFn = ioOpts.startDetachedWorkerFn || startDetachedWorker;
    const { pid, logPath } = startWorkerFn(state.run_dir, repoRoot);
    io.stdout.write(
      [
        `STARTED: ${state.run_id}`,
        `RUN_DIR: ${state.run_dir}`,
        `REPO: ${state.repo_dir}`,
        ...(state.scope && state.scope.length ? [`SCOPE: ${state.scope.join(", ")}`] : []),
        `WORKER_PID: ${pid}`,
        `LOG: ${logPath}`,
        `ORDER: ${state.order.join(" -> ")}`,
        `NEXT: 数分後に \`sao status --run ${state.run_id}\` で進捗を確認してください`,
        "",
      ].join("\n")
    );
    return 0;
  }

  if (cmd === "_worker") {
    if (!flags["run-dir"]) {
      io.stderr.write("エラー: --run-dir が必要です\n");
      return 2;
    }
    const finalState = await executePipeline(flags["run-dir"], { repoRoot });
    return exitCodeForState(finalState);
  }

  if (cmd === "status") {
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      io.stderr.write("エラー: 対象の実行フォルダが見つかりません\n");
      return 1;
    }
    io.stdout.write(formatStatus(runDir));
    return 0;
  }

  if (cmd === "resume") {
    if (flags.order || flags.interactive) {
      io.stderr.write("エラー: 再開時は開始時に承認したモデル順を変更できません。別の順番で監査する場合は `sao start` で新しい監査を実行してください\n");
      return 2;
    }
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      io.stderr.write("エラー: 再開対象の実行フォルダが見つかりません\n");
      return 1;
    }
    if (flags.foreground) {
      const finalState = await executePipeline(runDir, { repoRoot });
      io.stdout.write(formatStatus(runDir));
      return exitCodeForState(finalState);
    }
    const { pid, logPath } = startDetachedWorker(runDir, repoRoot);
    io.stdout.write(`RESUMED: ${path.basename(runDir)} (PID ${pid}, LOG ${logPath})\nNEXT: \`sao status --run ${path.basename(runDir)}\`\n`);
    return 0;
  }

  if (cmd === "report") {
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      io.stderr.write("エラー: 対象の実行フォルダが見つかりません\n");
      return 1;
    }
    const manifest = await generateJapaneseReport({
      runDir,
      repoRoot,
      skipTranslate: Boolean(flags["skip-translate"]),
    });
    io.stdout.write(
      [
        `REPORT_READY: ${manifest.summary_file}`,
        `FINDINGS: ${manifest.total_findings}`,
        `CATEGORIES: ${manifest.categories.length}`,
        `EXHAUSTED: ${manifest.exhausted_count}`,
        `NEXT: \`${manifest.summary_file}\` を読み、ユーザーへ日本語で報告してください`,
        "",
      ].join("\n")
    );
    return 0;
  }

  if (cmd === "issues") {
    const sub = positionals[1];
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      io.stderr.write("エラー: 対象の実行フォルダが見つかりません\n");
      return 1;
    }
    if (sub === "plan") {
      const plan = planIssues({ runDir, repoOverride: flags.repo });
      if (flags.json) {
        io.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
      } else {
        io.stdout.write(formatIssuePlan(plan));
      }
      return 0;
    }
    if (sub === "create") {
      const res = createIssues({
        runDir,
        confirmToken: flags["confirm-token"],
        repoOverride: flags.repo,
      });
      if (flags.json) {
        io.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      } else {
        io.stdout.write(`ISSUES_SYNCED (${res.repo}): created=${res.counts.created}, skipped=${res.counts.skipped}, failed=${res.counts.failed}, unknown=${res.counts.unknown}\n`);
        for (const r of res.results) {
          io.stdout.write(`- [${r.status}] ${r.title}${r.url ? ` -> ${r.url}` : ""}${r.reason ? ` (${r.reason})` : ""}\n`);
        }
      }
      return res.counts.failed > 0 || res.counts.unknown > 0 ? 1 : 0;
    }
    io.stderr.write("使い方: sao issues <plan|create> [オプション]\n");
    return 2;
  }

  io.stderr.write(`不明なサブコマンドです: ${cmd}\n`);
  printUsage(io.stdout);
  return 2;
}

module.exports = { main, parseFlags };
