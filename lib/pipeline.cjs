"use strict";

const childProcess = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const {
  findRepoRoot,
  getGitInfo,
  getSelfCommit,
  getStateDir,
  getUpstreamCommit,
  getUpstreamDir,
  loadConfig,
  nowIso,
  readJsonFile,
  resolveCli,
  runTimestamp,
  sha256,
  writeFileAtomic,
  writeJsonAtomic,
} = require("./common.cjs");
const { runFallbackPasses, listPackets } = require("./fallback.cjs");
const { runPreflight } = require("./preflight.cjs");
const { generateJapaneseReport } = require("./report.cjs");

function getRunsRoot() {
  return path.join(getStateDir(), "runs");
}

function resolveRunDir(runIdOrPath) {
  if (!runIdOrPath) {
    const root = getRunsRoot();
    if (!fs.existsSync(root)) return null;
    const candidates = fs
      .readdirSync(root, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => {
        const full = path.join(root, d.name);
        const statePath = path.join(full, "state.json");
        let sortKey = 0;
        if (fs.existsSync(statePath)) {
          try {
            const st = readJsonFile(statePath);
            const ts = Date.parse(st.created_at || st.updated_at || "");
            if (Number.isFinite(ts)) sortKey = ts;
          } catch {
            // fallback to stat mtime
          }
        }
        if (!sortKey) {
          try {
            sortKey = fs.statSync(full).mtimeMs;
          } catch {
            sortKey = 0;
          }
        }
        return { full, sortKey, name: d.name };
      })
      .sort((a, b) => a.sortKey - b.sortKey || a.name.localeCompare(b.name));
    if (!candidates.length) return null;
    return candidates[candidates.length - 1].full;
  }
  const asPath = path.resolve(runIdOrPath);
  if (fs.existsSync(asPath) && fs.statSync(asPath).isDirectory()) return asPath;
  const underRuns = path.join(getRunsRoot(), runIdOrPath);
  if (fs.existsSync(underRuns) && fs.statSync(underRuns).isDirectory()) return underRuns;
  return null;
}

function runNodeScript(scriptPath, args, allowedExitCodes = [0]) {
  const res = childProcess.spawnSync(process.execPath, [scriptPath, ...args], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  if (!allowedExitCodes.includes(res.status)) {
    const detail = `${res.stderr || ""}\n${res.stdout || ""}`.trim().slice(-1000);
    const err = new Error(`${path.basename(scriptPath)} が終了コード ${res.status} で失敗しました: ${detail}`);
    err.exitCode = res.status;
    err.stdout = res.stdout;
    err.stderr = res.stderr;
    throw err;
  }
  return res;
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

function isRunActive(runDir) {
  const lockPath = path.join(runDir, "run.lock");
  if (fs.existsSync(lockPath)) {
    try {
      const lock = readJsonFile(lockPath);
      if (isPidAlive(lock.pid)) return { active: true, pid: lock.pid };
    } catch {
      // ignore
    }
  }
  const statePath = path.join(runDir, "state.json");
  if (fs.existsSync(statePath)) {
    try {
      const st = readJsonFile(statePath);
      if (st.status === "running" && isPidAlive(st.worker_pid)) {
        return { active: true, pid: st.worker_pid };
      }
    } catch {
      // ignore
    }
  }
  return { active: false, pid: null };
}

function acquireRunLock(runDir) {
  const lockPath = path.join(runDir, "run.lock");
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = fs.openSync(lockPath, "wx");
      try {
        fs.writeFileSync(fd, `${JSON.stringify({ pid: process.pid, started_at: nowIso() }, null, 2)}\n`, "utf8");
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
        throw new Error(`この実行（${path.basename(runDir)}）は既に PID ${existingPid} で稼働中です`);
      }
      // Stale lock -> remove and retry wx once
      fs.rmSync(lockPath, { force: true });
    }
  }
  throw new Error(`ロックの取得に失敗しました: ${lockPath}`);
}

function updateState(runDir, patch) {
  const statePath = path.join(runDir, "state.json");
  const current = fs.existsSync(statePath) ? readJsonFile(statePath) : {};
  const next = { ...current, ...patch, updated_at: nowIso() };
  writeJsonAtomic(statePath, next);
  return next;
}

function hashResultsDir(resultsDir) {
  if (!fs.existsSync(resultsDir)) return "";
  const files = fs
    .readdirSync(resultsDir)
    .filter((f) => f.endsWith(".txt"))
    .sort();
  return sha256(
    files
      .map((f) => {
        const st = fs.statSync(path.join(resultsDir, f));
        return `${f}:${st.size}:${Math.floor(st.mtimeMs)}`;
      })
      .join("|")
  );
}

function createRun(opts) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const preflight = runPreflight({
    targetDir: opts.repoDir,
    order: opts.order,
    scope: opts.scope || [],
    modelsConfig,
    repoRoot,
    skipSelfTestCheck: opts.skipSelfTestCheck,
    skipLoginCheck: opts.skipLoginCheck,
  });
  if (!preflight.ok) {
    const err = new Error(`事前検査に失敗しました:\n- ${preflight.errors.join("\n- ")}`);
    err.preflight = preflight;
    throw err;
  }

  const suffix = crypto.randomBytes(3).toString("hex");
  const runId = opts.runId || `${preflight.target.repoSlug}-${(preflight.target.commit || "nogit").slice(0, 8)}-${runTimestamp()}-${suffix}`;
  const runDir = opts.runDir ? path.resolve(opts.runDir) : path.join(getRunsRoot(), runId);
  fs.mkdirSync(path.dirname(runDir), { recursive: true });
  try {
    fs.mkdirSync(runDir, { recursive: false });
  } catch (err) {
    if (err.code === "EEXIST") {
      throw new Error(`実行ディレクトリが既に存在します: ${runDir}`);
    }
    throw err;
  }

  const state = {
    version: 1,
    run_id: runId,
    run_dir: runDir,
    created_at: nowIso(),
    updated_at: nowIso(),
    stage: "INITIALIZED",
    status: "pending",
    error: null,
    repo_dir: preflight.target.root,
    requested_dir: preflight.target.requestedDir,
    git: preflight.target,
    order: preflight.order,
    want_issues: Boolean(opts.wantIssues),
    quick: Boolean(opts.quick),
    scope: preflight.effective_scope || [],
    exclude: opts.exclude || [],
    symlinks: opts.symlinks || "skip",
    skip_translate: Boolean(opts.skipTranslate),
    self_commit: getSelfCommit(repoRoot),
    upstream_commit: getUpstreamCommit(repoRoot),
    warnings: preflight.warnings,
    secret_files: preflight.secret_files,
  };
  writeJsonAtomic(path.join(runDir, "state.json"), state);
  return { state, preflight };
}

function validateResumeEnvironment(state, opts) {
  if (state.stage === "INITIALIZED") return;
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  if (state.git && state.git.isGit && state.git.commit) {
    const currentGit = getGitInfo(state.requested_dir || state.repo_dir);
    if (!currentGit.commit || currentGit.commit !== state.git.commit) {
      throw new Error(
        `再開エラー: 対象リポジトリのコミットが開始時から変更されています（開始時: ${state.git.commit.slice(0, 12)}, 現在: ${currentGit.commit ? currentGit.commit.slice(0, 12) : "取得不可"}）。新しい監査を実行してください`
      );
    }
  }
  if (state.upstream_commit) {
    const currentUpstream = getUpstreamCommit(repoRoot);
    if (currentUpstream && currentUpstream !== state.upstream_commit) {
      throw new Error(
        `再開エラー: Cloudflare upstream のバージョンが開始時から変更されています（開始時: ${state.upstream_commit.slice(0, 12)}, 現在: ${currentUpstream.slice(0, 12)}）。同一実行内での版混在を防ぐため新しい監査を実行してください`
      );
    }
  }
  const pre = runPreflight({
    targetDir: state.requested_dir || state.repo_dir,
    order: state.order,
    scope: state.scope,
    modelsConfig,
    repoRoot,
    skipSelfTestCheck: opts.skipSelfTestCheck,
    skipLoginCheck: opts.skipLoginCheck,
  });
  if (!pre.ok) {
    throw new Error(`再開前の環境検証に失敗しました:\n- ${pre.errors.join("\n- ")}`);
  }
}

async function executePipeline(runDir, opts = {}) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const upstreamDir = opts.upstreamDir || getUpstreamDir(repoRoot);
  const statePath = path.join(runDir, "state.json");
  if (!fs.existsSync(statePath)) throw new Error(`state.json が見つかりません: ${runDir}`);

  const releaseLock = acquireRunLock(runDir);
  try {
    let state = readJsonFile(statePath);
    validateResumeEnvironment(state, { ...opts, repoRoot, modelsConfig });

    const repoDir = state.repo_dir;
    state = updateState(runDir, { status: "running", error: null });

    // 1. Advise (non-blocking info)
    const adviseOut = path.join(runDir, "advise.txt");
    const adviseScript = path.join(upstreamDir, "advise.cjs");
    if (!fs.existsSync(adviseOut) && fs.existsSync(adviseScript)) {
      const adv = childProcess.spawnSync(process.execPath, [adviseScript, "--repo", repoDir], { encoding: "utf8", timeout: 60000 });
      if (adv.stdout || adv.stderr) {
        writeFileAtomic(adviseOut, `${adv.stdout || ""}${adv.stderr ? `\n${adv.stderr}` : ""}`);
      }
    }

    // 2. Plan units
    const planDir = path.join(runDir, "plan");
    const planJson = path.join(planDir, "plan.json");
    if (!fs.existsSync(planJson)) {
      updateState(runDir, { stage: "PLANNING" });
      const planArgs = ["--repo", repoDir, "--out", planDir];
      for (const s of state.scope || []) planArgs.push("--scope", s);
      for (const e of state.exclude || []) planArgs.push("--exclude", e);
      if (state.symlinks === "accept") planArgs.push("--accept-symlinks");
      else planArgs.push("--skip-symlinks");
      const planRes = runNodeScript(path.join(upstreamDir, "unit-review", "plan-units.cjs"), planArgs, [0, 10]);
      if (planRes.status === 10) {
        return updateState(runDir, {
          stage: "NO_TARGETS",
          status: "no_targets",
          note: "監査対象ファイルが 0 件でした（--scope / --exclude 指定を確認してください）",
        });
      }
    }
    updateState(runDir, { stage: "PLANNED" });

    // 3. Unit review with cross-provider fallback
    const packetsDir = path.join(planDir, "packets");
    const resultsDir = path.join(runDir, "results");
    const priorResultsHash = state.results_hash || null;
    updateState(runDir, { stage: "REVIEW" });
    const unitRes = await runFallbackPasses({
      packetsDir,
      repliesDir: resultsDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: state.order,
      modelsConfig,
      repoRoot,
      upstreamDir,
      stageName: "unit-review",
      parallelOverride: opts.parallelOverride,
      timeoutOverride: opts.timeoutOverride,
      circuitBreaker: opts.circuitBreaker,
    });
    const currentResultsHash = hashResultsDir(resultsDir);
    updateState(runDir, { unit_review_ledger: unitRes.ledger, results_hash: currentResultsHash });

    if (unitRes.ledger.status === "aborted_fatal" || unitRes.ledger.status === "circuit_breaker_tripped" || unitRes.ledger.status === "interrupted") {
      return updateState(runDir, {
        status: unitRes.ledger.status === "interrupted" ? "interrupted" : "needs_attention",
        error: unitRes.ledger.stop_reason,
      });
    }

    // If new unit replies arrived on resume, archive stale downstream check/cross-unit artifacts so new findings are checked cleanly
    const checkPacketsDir = path.join(runDir, "check-packets");
    const checkVerdictsDir = path.join(runDir, "check-verdicts");
    const crossPacketsDir = path.join(runDir, "cross-unit-packets");
    const crossRepliesDir = path.join(runDir, "cross-unit-replies");
    const crossOutDir = path.join(runDir, "cross-unit-r1");
    if (priorResultsHash && priorResultsHash !== currentResultsHash) {
      const archiveStamp = Date.now();
      for (const dir of [checkPacketsDir, checkVerdictsDir, crossPacketsDir, crossRepliesDir, crossOutDir]) {
        if (fs.existsSync(dir)) {
          fs.renameSync(dir, `${dir}.prev.${archiveStamp}`);
        }
      }
    }

    // 4. Merge units + generate second-check packets
    const reportDir = path.join(runDir, "report");
    updateState(runDir, { stage: "MERGING" });
    runNodeScript(
      path.join(upstreamDir, "unit-review", "merge-units.cjs"),
      [
        "--plan",
        planJson,
        "--results",
        resultsDir,
        "--out",
        reportDir,
        "--repo",
        repoDir,
        "--check-packets",
        checkPacketsDir,
        "--check-severity",
        "low",
      ],
      [0, 3]
    );
    updateState(runDir, { stage: "MERGED" });

    // 5. Second check (if check packets were generated)
    const checkPackets = listPackets(checkPacketsDir);
    if (checkPackets.length > 0) {
      updateState(runDir, { stage: "SECOND_CHECK" });
      const checkRes = await runFallbackPasses({
        packetsDir: checkPacketsDir,
        repliesDir: checkVerdictsDir,
        repoDir,
        marker: "=== FINDINGS TO CHECK ===",
        order: state.order,
        modelsConfig,
        repoRoot,
        upstreamDir,
        stageName: "second-check",
        parallelOverride: opts.parallelOverride,
        timeoutOverride: opts.timeoutOverride,
        circuitBreaker: opts.circuitBreaker,
      });
      updateState(runDir, { second_check_ledger: checkRes.ledger });
      if (checkRes.ledger.status === "aborted_fatal" || checkRes.ledger.status === "circuit_breaker_tripped" || checkRes.ledger.status === "interrupted") {
        return updateState(runDir, {
          status: checkRes.ledger.status === "interrupted" ? "interrupted" : "needs_attention",
          error: checkRes.ledger.stop_reason,
        });
      }
      runNodeScript(
        path.join(upstreamDir, "unit-review", "merge-units.cjs"),
        [
          "--plan",
          planJson,
          "--results",
          resultsDir,
          "--out",
          reportDir,
          "--repo",
          repoDir,
          "--verdicts",
          checkVerdictsDir,
          "--check-severity",
          "low",
        ],
        [0, 3]
      );
    }

    // 6. Cross-unit pass round 1 (skipped in --quick mode)
    const findingsJsonPath = path.join(reportDir, "findings.json");
    if (!state.quick && fs.existsSync(findingsJsonPath)) {
      if (!fs.existsSync(path.join(crossOutDir, "cross-unit.json"))) {
        updateState(runDir, { stage: "CROSS_UNIT" });
        runNodeScript(
          path.join(upstreamDir, "unit-review", "cross-unit.cjs"),
          ["--report", findingsJsonPath, "--plan", planJson, "--out", crossPacketsDir, "--repo", repoDir],
          [0]
        );
        const crossPackets = listPackets(crossPacketsDir);
        if (crossPackets.length > 0) {
          const crossRes = await runFallbackPasses({
            packetsDir: crossPacketsDir,
            repliesDir: crossRepliesDir,
            repoDir,
            marker: "=== CROSS-UNIT DATA ===",
            order: state.order,
            modelsConfig,
            repoRoot,
            upstreamDir,
            stageName: "cross-unit-r1",
            parallelOverride: opts.parallelOverride,
            timeoutOverride: opts.timeoutOverride,
            circuitBreaker: opts.circuitBreaker,
          });
          updateState(runDir, { cross_unit_ledger: crossRes.ledger });
          if (crossRes.ledger.status === "aborted_fatal" || crossRes.ledger.status === "circuit_breaker_tripped" || crossRes.ledger.status === "interrupted") {
            return updateState(runDir, {
              status: crossRes.ledger.status === "interrupted" ? "interrupted" : "needs_attention",
              error: crossRes.ledger.stop_reason,
            });
          }
          runNodeScript(
            path.join(upstreamDir, "unit-review", "cross-unit.cjs"),
            [
              "--report",
              findingsJsonPath,
              "--packets",
              crossPacketsDir,
              "--replies",
              crossRepliesDir,
              "--out",
              crossOutDir,
              "--repo",
              repoDir,
            ],
            [0, 3]
          );
        }
      }
    }

    // 7. Final report (upstream)
    updateState(runDir, { stage: "FINAL_REPORT" });
    runNodeScript(
      path.join(upstreamDir, "unit-review", "final-report.cjs"),
      ["--out", runDir, "--repo", repoDir],
      [0, 3]
    );

    // 8. Japanese report + categorized markdown
    updateState(runDir, { stage: "JA_REPORT" });
    const manifest = await generateJapaneseReport({
      runDir,
      repoRoot,
      modelsConfig,
      skipTranslate: state.skip_translate || opts.skipTranslate,
      translatorFn: opts.translatorFn,
    });

    const isIncomplete = manifest.exhausted_count > 0 || manifest.status === "incomplete";
    return updateState(runDir, {
      stage: "JA_REPORT_READY",
      status: isIncomplete ? "completed_partial" : "completed",
      ja_manifest: path.join(runDir, "ja-report", "manifest.json"),
      summary_counts: {
        findings: manifest.total_findings,
        categories: manifest.categories.length,
        exhausted: manifest.exhausted_count,
        thin_zero: manifest.thin_zero_count,
      },
    });
  } catch (err) {
    updateState(runDir, { status: "failed", error: err.message });
    throw err;
  } finally {
    releaseLock();
  }
}

function startDetachedWorker(runDir, repoRoot = findRepoRoot()) {
  const active = isRunActive(runDir);
  if (active.active) {
    throw new Error(`この実行（${path.basename(runDir)}）は既に PID ${active.pid} で稼働中です`);
  }
  const logPath = path.join(runDir, "worker.log");
  const outFd = fs.openSync(logPath, "a");
  const saoBin = path.join(repoRoot, "bin", "sao");
  const caffeinate = process.platform === "darwin" ? resolveCli("caffeinate") : null;
  const cmd = caffeinate || process.execPath;
  const args = caffeinate ? ["-i", process.execPath, saoBin, "_worker", "--run-dir", runDir] : [saoBin, "_worker", "--run-dir", runDir];

  const child = childProcess.spawn(cmd, args, {
    detached: true,
    stdio: ["ignore", outFd, outFd],
    env: process.env,
  });
  child.unref();
  fs.closeSync(outFd);
  updateState(runDir, { worker_pid: child.pid, status: "running" });
  return { pid: child.pid, logPath };
}

function formatStatus(runDir) {
  const statePath = path.join(runDir, "state.json");
  if (!fs.existsSync(statePath)) throw new Error(`state.json が見つかりません: ${runDir}`);
  const state = readJsonFile(statePath);
  const { active: alive, pid: activePid } = isRunActive(runDir);

  const lines = [
    `RUN_ID: ${state.run_id}`,
    `RUN_DIR: ${state.run_dir}`,
    `REPO: ${state.repo_dir} (${state.git && state.git.commit ? state.git.commit.slice(0, 12) : "nogit"})`,
    ...(state.scope && state.scope.length ? [`SCOPE: ${state.scope.join(", ")}`] : []),
    `ORDER: ${(state.order || []).join(" -> ")}`,
    `STAGE: ${state.stage} | STATUS: ${state.status}${alive ? ` (PID ${activePid} 稼働中)` : ""}`,
  ];

  const ledger = state.unit_review_ledger;
  if (ledger) {
    const prov = Object.entries(ledger.answered_by_provider || {})
      .map(([k, v]) => `${k}=${v}`)
      .join(", ");
    lines.push(`UNIT_REVIEW: ${ledger.answered_packets}/${ledger.total_packets} 完了, 未調査=${ledger.exhausted_packets}${prov ? ` (${prov})` : ""}`);
  }
  if (state.summary_counts) {
    lines.push(`REPORT: 所見=${state.summary_counts.findings}件, カテゴリMD=${state.summary_counts.categories}件, 未調査=${state.summary_counts.exhausted}件`);
    lines.push(`SUMMARY_MD: ${path.join(runDir, "ja-report", "00-概要.md")}`);
  }
  if (state.note) {
    lines.push(`NOTE: ${state.note}`);
  }
  if (state.error) {
    lines.push(`ERROR: ${state.error}`);
  }

  let nextCmd = "";
  if (alive) {
    nextCmd = `数分待ってから \`sao status --run ${state.run_id}\` を再実行してください`;
  } else if (state.status === "no_targets") {
    nextCmd = "監査対象ファイルが 0 件でした。対象パスや --scope / --exclude を確認してください";
  } else if ((state.status === "completed" || state.status === "completed_partial") && state.ja_manifest) {
    if (state.want_issues && state.summary_counts && state.summary_counts.categories > 0) {
      nextCmd = `\`${path.join(runDir, "ja-report", "00-概要.md")}\` を日本語報告し、続けて \`sao issues plan --run ${state.run_id}\` で Issue 作成計画を確認してください`;
    } else {
      nextCmd = `\`${path.join(runDir, "ja-report", "00-概要.md")}\` を読み、ユーザーへ日本語で結果を報告してください`;
    }
  } else if (state.status === "needs_attention" || state.status === "interrupted" || state.status === "failed") {
    nextCmd = `エラー原因を確認・解消後、\`sao resume --run ${state.run_id}\` で再開できます`;
  } else {
    nextCmd = `\`sao resume --run ${state.run_id}\` で実行を開始してください`;
  }
  lines.push(`NEXT: ${nextCmd}`);
  return `${lines.join("\n")}\n`;
}

module.exports = {
  acquireRunLock,
  createRun,
  executePipeline,
  formatStatus,
  getRunsRoot,
  isPidAlive,
  isRunActive,
  resolveRunDir,
  startDetachedWorker,
};
