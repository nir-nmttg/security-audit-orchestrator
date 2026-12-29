"use strict";

const childProcess = require("child_process");
const path = require("path");
const { findRepoRoot, readJsonFile } = require("./common.cjs");
const { formatDoctorReport, runDoctor } = require("./doctor.cjs");
const { createIssues, formatIssuePlan, planIssues } = require("./issues.cjs");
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
          val = argv[i + 1];
          i += 1;
        }
        if (MULTI_FLAGS.has(key)) {
          if (!flags[key]) flags[key] = [];
          flags[key].push(val);
        } else {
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

function printUsage() {
  process.stdout.write(
    [
      "使い方: sao <サブコマンド> [オプション]",
      "",
      "サブコマンド:",
      "  sync-upstream [--check]",
      "      Cloudflare security-audit-skill を最新版（main）へ更新・確認する",
      "  doctor [--self-test] [--providers astra,neon,opus] [--json]",
      "      環境・CLI認証・リンク・--self-test 状態を診断する",
      "  preflight --repo <dir> --order <a,b,c> [--scope <path>] [--skip-self-test] [--json]",
      "      監査前の前提・優先順位・秘密ファイル混入を検査する",
      "  start --repo <dir> --order <a,b,c> [--want-issues] [--quick] [--scope <path>] [--exclude <path>] [--skip-translate] [--foreground]",
      "      セキュリティ監査を開始する（既定はバックグラウンド実行）",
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

function exitCodeForState(state) {
  if (!state) return 1;
  if (state.status === "completed" || state.status === "completed_partial" || state.status === "no_targets") return 0;
  if (state.status === "interrupted") return 130;
  return 1;
}

async function main(argv) {
  const { positionals, flags } = parseFlags(argv);
  const cmd = positionals[0];
  if (!cmd || flags.help) {
    printUsage();
    return 0;
  }

  const repoRoot = findRepoRoot();

  if (cmd === "version") {
    const pkg = readJsonFile(path.join(repoRoot, "package.json"));
    process.stdout.write(`sao ${pkg.version}\n`);
    return 0;
  }

  if (cmd === "sync-upstream") {
    const syncScript = path.join(repoRoot, "scripts", "sync-upstream.sh");
    const args = flags.check ? [syncScript, "--check"] : [syncScript];
    const res = childProcess.spawnSync("bash", args, { stdio: "inherit" });
    return res.status === null ? 1 : res.status;
  }

  if (cmd === "doctor") {
    const onlyProviders = flags.providers ? String(flags.providers).split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : null;
    const report = runDoctor({
      repoRoot,
      runSelfTest: Boolean(flags["self-test"]),
      onlyProviders,
      skipLogin: Boolean(flags["skip-login"]),
    });
    if (flags.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(formatDoctorReport(report));
    }
    if (flags["self-test"]) {
      const checked = onlyProviders || Object.keys(report.providers);
      const allPassed = checked.every((a) => report.providers[a] && report.providers[a].self_test.status === "passed");
      return allPassed ? 0 : 1;
    }
    return report.upstream_ready ? 0 : 1;
  }

  if (cmd === "preflight") {
    const res = runPreflight({
      targetDir: flags.repo || process.cwd(),
      order: flags.order,
      scope: flags.scope || [],
      repoRoot,
      skipSelfTestCheck: Boolean(flags["skip-self-test"]),
      skipLoginCheck: Boolean(flags["skip-login"]),
    });
    if (flags.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(`PREFLIGHT: ${res.ok ? "OK" : "FAILED"}\n`);
      if (res.target) process.stdout.write(`TARGET: ${res.target.root} (${res.target.commit ? res.target.commit.slice(0, 12) : "nogit"})\n`);
      if (res.effective_scope && res.effective_scope.length) process.stdout.write(`SCOPE: ${res.effective_scope.join(", ")}\n`);
      if (res.order) process.stdout.write(`ORDER: ${res.order.join(" -> ")}\n`);
      for (const w of res.warnings) process.stdout.write(`WARNING: ${w}\n`);
      for (const e of res.errors) process.stdout.write(`ERROR: ${e}\n`);
    }
    return res.ok ? 0 : 1;
  }

  if (cmd === "start") {
    if (!flags.order) {
      process.stderr.write("エラー: --order を明示指定してください（例: --order astra,neon,opus）\n");
      return 2;
    }
    if (flags["skip-self-test"] || flags["skip-login"]) {
      process.stderr.write("エラー: start では --skip-self-test / --skip-login を指定できません。先に `sao doctor --self-test` を通過させてください\n");
      return 2;
    }
    const { state, preflight } = createRun({
      repoRoot,
      repoDir: flags.repo || process.cwd(),
      order: flags.order,
      wantIssues: Boolean(flags["want-issues"]),
      quick: Boolean(flags.quick),
      scope: flags.scope || [],
      exclude: flags.exclude || [],
      symlinks: flags["accept-symlinks"] ? "accept" : "skip",
      skipTranslate: Boolean(flags["skip-translate"]),
    });
    for (const w of preflight.warnings) {
      process.stderr.write(`WARNING: ${w}\n`);
    }
    if (flags.foreground) {
      const finalState = await executePipeline(state.run_dir, { repoRoot, skipTranslate: Boolean(flags["skip-translate"]) });
      process.stdout.write(formatStatus(state.run_dir));
      return exitCodeForState(finalState);
    }
    const { pid, logPath } = startDetachedWorker(state.run_dir, repoRoot);
    process.stdout.write(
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
      process.stderr.write("エラー: --run-dir が必要です\n");
      return 2;
    }
    const finalState = await executePipeline(flags["run-dir"], { repoRoot });
    return exitCodeForState(finalState);
  }

  if (cmd === "status") {
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      process.stderr.write("エラー: 対象の実行フォルダが見つかりません\n");
      return 1;
    }
    process.stdout.write(formatStatus(runDir));
    return 0;
  }

  if (cmd === "resume") {
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      process.stderr.write("エラー: 再開対象の実行フォルダが見つかりません\n");
      return 1;
    }
    if (flags.foreground) {
      const finalState = await executePipeline(runDir, { repoRoot });
      process.stdout.write(formatStatus(runDir));
      return exitCodeForState(finalState);
    }
    const { pid, logPath } = startDetachedWorker(runDir, repoRoot);
    process.stdout.write(`RESUMED: ${path.basename(runDir)} (PID ${pid}, LOG ${logPath})\nNEXT: \`sao status --run ${path.basename(runDir)}\`\n`);
    return 0;
  }

  if (cmd === "report") {
    const runDir = resolveRunDir(flags.run);
    if (!runDir) {
      process.stderr.write("エラー: 対象の実行フォルダが見つかりません\n");
      return 1;
    }
    const manifest = await generateJapaneseReport({
      runDir,
      repoRoot,
      skipTranslate: Boolean(flags["skip-translate"]),
    });
    process.stdout.write(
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
      process.stderr.write("エラー: 対象の実行フォルダが見つかりません\n");
      return 1;
    }
    if (sub === "plan") {
      const plan = planIssues({ runDir, repoOverride: flags.repo });
      if (flags.json) {
        process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
      } else {
        process.stdout.write(formatIssuePlan(plan));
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
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      } else {
        process.stdout.write(`ISSUES_SYNCED (${res.repo}): created=${res.counts.created}, skipped=${res.counts.skipped}, failed=${res.counts.failed}, unknown=${res.counts.unknown}\n`);
        for (const r of res.results) {
          process.stdout.write(`- [${r.status}] ${r.title}${r.url ? ` -> ${r.url}` : ""}${r.reason ? ` (${r.reason})` : ""}\n`);
        }
      }
      return res.counts.failed > 0 || res.counts.unknown > 0 ? 1 : 0;
    }
    process.stderr.write("使い方: sao issues <plan|create> [オプション]\n");
    return 2;
  }

  process.stderr.write(`不明なサブコマンドです: ${cmd}\n`);
  printUsage();
  return 2;
}

module.exports = { main, parseFlags };
