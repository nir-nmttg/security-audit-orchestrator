"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");
const {
  appendJsonl,
  buildEnhancedPath,
  findRepoRoot,
  getUpstreamDir,
  loadConfig,
  nowIso,
  readJsonl,
  resolveMaxModels,
  writeJsonAtomic,
} = require("./common.cjs");
const { resolveLauncherArg, resolveProviderCli } = require("./doctor.cjs");

const FATAL_ERROR_PATTERNS = [
  /not logged in/i,
  /authentication (?:failed|required|error)/i,
  /\b401\s+unauthorized\b/i,
  /invalid[_ ]api[_ ]key/i,
  /spawn\s+\S+\s+ENOENT/i,
  /command not found/i,
  /tool isolation unverified/i,
  /self-test: FAILED/i,
];

function compileRefusalPatterns(refusalConfig) {
  const list = Array.isArray(refusalConfig && refusalConfig.patterns) ? refusalConfig.patterns : [];
  return list.map((src) => ({ src, re: new RegExp(src, "i") }));
}

function tryExtractResultObject(rawText, upstreamDir) {
  const gatePath = upstreamDir ? path.join(upstreamDir, "diff-review", "gate.cjs") : null;
  if (gatePath && fs.existsSync(gatePath)) {
    const gate = require(gatePath);
    for (const field of gate.RESULT_FIELDS || ["findings", "verdicts", "resolutions", "states", "entries"]) {
      if (!rawText.includes(`"${field}"`)) continue;
      try {
        return { field, obj: gate.extractObject(rawText, field, "agent") };
      } catch {
        // try next field
      }
    }
  }
  try {
    const parsed = JSON.parse(rawText);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const field = ["findings", "verdicts", "resolutions", "states", "entries"].find((k) => Array.isArray(parsed[k]));
      if (field) return { field, obj: parsed };
    }
  } catch {
    // not raw JSON
  }
  return null;
}

function detectDisguisedRefusal(replyText, refusalConfig, upstreamDir) {
  const extracted = tryExtractResultObject(replyText, upstreamDir);
  if (!extracted) return { isRefusal: false, isThinZero: false, reason: null };
  const { field, obj } = extracted;
  const arr = Array.isArray(obj[field]) ? obj[field] : [];
  const leads = Array.isArray(obj.leads) ? obj.leads : [];
  const open = Array.isArray(obj.open) ? obj.open : [];
  const notes = typeof obj.notes === "string" ? obj.notes : "";
  const compiled = compileRefusalPatterns(refusalConfig);

  if (arr.length === 0) {
    const inspectText = `${notes}\n${replyText}`;
    for (const { src, re } of compiled) {
      if (re.test(inspectText)) {
        return { isRefusal: true, isThinZero: false, reason: `disguised_refusal:${src}` };
      }
    }
    const minChars = Number(refusalConfig && refusalConfig.min_suspicious_empty_reply_chars) || 180;
    if (field === "findings" && leads.length === 0 && open.length === 0 && notes.trim().length < minChars) {
      return { isRefusal: false, isThinZero: true, reason: "thin_zero_reply" };
    }
  }
  return { isRefusal: false, isThinZero: false, reason: null };
}

function classifyFailureLabel(logLine, stderrText, exitCode, rawErrTail = "") {
  const cliStderr = `${stderrText || ""}\n${rawErrTail || ""}`;
  const combined = `${logLine || ""}\n${cliStderr}`;
  if (exitCode === 5 || /self-test: FAILED|tool isolation unverified/i.test(combined)) return { fatal: true, label: "self_test_failed" };
  if (exitCode === 2) return { fatal: true, label: "bad_arguments" };
  // CLI stderr fatal patterns (auth / binary missing) take precedence over generic empty-output wording
  if (FATAL_ERROR_PATTERNS.some((re) => re.test(cliStderr))) return { fatal: true, label: "auth_or_env_fatal" };
  // Check refusal before generic log fatal scan so model refusal text mentioning "unauthorized access" is not fatal
  if (/refusal|declined|safety classifier|cybersecurity policy|daybreak/i.test(combined)) return { fatal: false, label: "refused" };
  if (FATAL_ERROR_PATTERNS.some((re) => re.test(logLine || ""))) return { fatal: true, label: "auth_or_env_fatal" };
  if (/time limit|timed out|killed/i.test(combined)) return { fatal: false, label: "timeout" };
  if (/unfinished/i.test(combined)) return { fatal: false, label: "unfinished" };
  if (/invalid|not valid JSON|no result object|no object/i.test(combined)) return { fatal: false, label: "invalid" };
  if (/empty/i.test(combined)) return { fatal: false, label: "empty" };
  return { fatal: false, label: "error" };
}

function readRawErrTail(repliesDir, packet) {
  const rawDir = path.join(repliesDir, "raw");
  if (!fs.existsSync(rawDir)) return "";
  try {
    const candidates = fs.readdirSync(rawDir).filter((f) => f.startsWith(`${packet}.`) && f.endsWith(".err"));
    if (!candidates.length) return "";
    const text = fs.readFileSync(path.join(rawDir, candidates[candidates.length - 1]), "utf8");
    return text.slice(-500);
  } catch {
    return "";
  }
}

function nextPassSeqDir(passesRoot, alias) {
  let seq = 1;
  if (fs.existsSync(passesRoot)) {
    for (const name of fs.readdirSync(passesRoot)) {
      const m = /^pass-(\d+)-/.exec(name);
      if (m) seq = Math.max(seq, Number(m[1]) + 1);
    }
  }
  return { seq, dir: path.join(passesRoot, `pass-${seq}-${alias}`) };
}

function snapshotPassArtifacts(repliesDir, passDir, packets) {
  fs.mkdirSync(passDir, { recursive: true });
  const runAgentsJson = path.join(repliesDir, "run-agents.json");
  if (fs.existsSync(runAgentsJson)) {
    fs.copyFileSync(runAgentsJson, path.join(passDir, "run-agents.json"));
  }
  const runAgentsLog = path.join(repliesDir, "run-agents.log");
  if (fs.existsSync(runAgentsLog)) {
    fs.copyFileSync(runAgentsLog, path.join(passDir, "run-agents.log"));
  }
  const rawSrc = path.join(repliesDir, "raw");
  const rawDst = path.join(passDir, "raw");
  if (fs.existsSync(rawSrc)) {
    fs.mkdirSync(rawDst, { recursive: true });
    const packetSet = new Set(packets);
    for (const file of fs.readdirSync(rawSrc)) {
      const base = file.split(".")[0];
      if (!packetSet.size || packetSet.has(base)) {
        const srcPath = path.join(rawSrc, file);
        const dstPath = path.join(rawDst, file);
        if (fs.statSync(srcPath).isFile()) {
          fs.copyFileSync(srcPath, dstPath);
        }
      }
    }
  }
}

function listPackets(packetsDir) {
  if (!fs.existsSync(packetsDir)) return [];
  return fs
    .readdirSync(packetsDir)
    .filter((f) => f.endsWith(".md"))
    .map((f) => f.slice(0, -3))
    .sort();
}

function extractPacketLogLine(logText, packet) {
  const lines = String(logText || "").split(/\r?\n/);
  const needle = ` ${packet}: `;
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    if (lines[i].includes(needle)) return lines[i];
  }
  return "";
}

function killProcessGroup(child, signal = "SIGTERM") {
  if (!child || child.exitCode !== null) return;
  try {
    process.kill(-child.pid, signal);
  } catch {
    try {
      child.kill(signal);
    } catch {
      // already exited
    }
  }
}

function spawnRunAgents(runAgentsPath, args, env) {
  return new Promise((resolve) => {
    const child = childProcess.spawn(process.execPath, [runAgentsPath, ...args], {
      env: { ...process.env, ...(env || {}) },
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let interruptedSignal = null;
    let killTimer = null;

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });

    const cleanup = () => {
      process.removeListener("SIGINT", onSignal);
      process.removeListener("SIGTERM", onSignal);
      if (killTimer) clearTimeout(killTimer);
    };

    const finish = (code, signal) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        code: code === null ? (interruptedSignal === "SIGINT" ? 130 : interruptedSignal === "SIGTERM" ? 143 : 1) : code,
        signal: interruptedSignal || signal,
        stdout,
        stderr,
        interrupted: Boolean(interruptedSignal),
      });
    };

    const onSignal = (sig) => {
      if (interruptedSignal) return;
      interruptedSignal = sig;
      process.removeListener("SIGINT", onSignal);
      process.removeListener("SIGTERM", onSignal);
      killProcessGroup(child, "SIGTERM");
      // Keep event loop alive until child exits or SIGKILL fires so run.lock is never released early
      killTimer = setTimeout(() => {
        killProcessGroup(child, "SIGKILL");
        setTimeout(() => finish(sig === "SIGINT" ? 130 : 143, sig), 500);
      }, 3000);
    };

    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);

    child.on("error", (err) => {
      stderr = `${stderr}\n${err.message}`;
      finish(127, null);
    });
    child.on("exit", (code, signal) => {
      finish(code, signal);
    });
  });
}

async function runFallbackPasses(opts) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const refusalConfig = opts.refusalConfig || loadConfig("refusal-patterns", repoRoot);
  const upstreamDir = opts.upstreamDir || getUpstreamDir(repoRoot);
  const runAgentsPath = opts.runAgentsPath || path.join(upstreamDir, "delegate", "run-agents.cjs");

  if (!fs.existsSync(runAgentsPath)) {
    throw new Error(`run-agents.cjs が見つかりません: ${runAgentsPath}`);
  }

  const maxPasses = resolveMaxModels(modelsConfig);
  const rawOrder = opts.order !== undefined ? opts.order : modelsConfig.default_order;
  if (!Array.isArray(rawOrder) || rawOrder.length === 0) throw new Error("実行するプロバイダ優先順位が空です");
  const order = rawOrder.slice(0, maxPasses);

  fs.mkdirSync(opts.repliesDir, { recursive: true });
  const passesRoot = path.join(opts.repliesDir, "passes");
  fs.mkdirSync(passesRoot, { recursive: true });
  const attemptsPath = path.join(opts.repliesDir, "attempts.jsonl");
  const ledgerPath = path.join(opts.repliesDir, "fallback-ledger.json");
  const exhaustedPath = path.join(opts.repliesDir, "exhausted.json");

  const allPackets = listPackets(opts.packetsDir);
  const stageName = opts.stageName || "review";
  const breakerCfg = opts.circuitBreaker || modelsConfig.circuit_breaker || { min_missing_count: 5, max_missing_ratio: 0.5 };

  // Reconstruct prior attempt history so resume never exceeds maxPasses or loops on already-tried providers.
  // Non-consuming outcomes (interrupted, auth/env fatal, self-test, bad args) do NOT consume a provider attempt.
  const NON_CONSUMING_OUTCOMES = new Set(["interrupted", "auth_or_env_fatal", "self_test_failed", "bad_arguments"]);
  const priorAttempts = readJsonl(attemptsPath);
  const triedAliasesByPacket = new Map();
  for (const a of priorAttempts) {
    if (!a.packet || !a.alias || NON_CONSUMING_OUTCOMES.has(a.outcome)) continue;
    if (!triedAliasesByPacket.has(a.packet)) triedAliasesByPacket.set(a.packet, new Set());
    triedAliasesByPacket.get(a.packet).add(a.alias);
  }

  const priorLedger = fs.existsSync(ledgerPath)
    ? (() => {
        try {
          return JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
        } catch {
          return null;
        }
      })()
    : null;
  const passSummaries = Array.isArray(priorLedger && priorLedger.passes) ? [...priorLedger.passes] : [];

  let status = "completed";
  let stopReason = null;

  for (let i = 0; i < order.length; i += 1) {
    const alias = order[i];
    const providerCfg = modelsConfig.providers[alias];
    if (!providerCfg) {
      status = "aborted_fatal";
      stopReason = `未知のプロバイダ設定: ${alias}`;
      break;
    }

    const pending = allPackets.filter((name) => {
      if (fs.existsSync(path.join(opts.repliesDir, `${name}.txt`))) return false;
      const tried = triedAliasesByPacket.get(name);
      if (tried && (tried.has(alias) || tried.size >= maxPasses)) return false;
      return true;
    });
    if (pending.length === 0) {
      continue;
    }

    const { seq: passSeq, dir: passDir } = nextPassSeqDir(passesRoot, alias);
    fs.mkdirSync(passDir, { recursive: true });

    const runLogPath = path.join(opts.repliesDir, "run-agents.log");
    const logOffsetBefore = fs.existsSync(runLogPath) ? fs.statSync(runLogPath).size : 0;

    const parallel = opts.parallelOverride || providerCfg.max_parallel || 4;
    const timeout = opts.timeoutOverride || providerCfg.timeout_seconds || 1200;
    const effort = providerCfg.effort;
    const cliPath = providerCfg.harness === "command" ? null : resolveProviderCli(providerCfg);
    const launcher = providerCfg.harness === "command" ? null : resolveLauncherArg(providerCfg, cliPath);

    const args = [
      "--harness",
      providerCfg.harness,
      "--packets",
      opts.packetsDir,
      "--replies",
      opts.repliesDir,
      "--repo",
      opts.repoDir,
      "--marker",
      opts.marker,
      "--model",
      providerCfg.model,
      "--parallel",
      String(parallel),
      "--timeout",
      String(timeout),
      "--retries",
      "0",
      "--yes",
    ];
    if (effort) args.push("--effort", effort);
    if (launcher) args.push("--launcher", launcher);
    if (providerCfg.harness === "command" && providerCfg.command) {
      args.push("--command", providerCfg.command);
    }
    for (const pkt of pending) args.push("--only", pkt);

    if (typeof opts.onProgress === "function") {
      opts.onProgress({ event: "pass_start", stage: stageName, pass: passSeq, alias, pendingCount: pending.length, model: providerCfg.model });
    }

    const startedAt = nowIso();
    const runEnv = { ...(opts.extraEnv || {}), PATH: buildEnhancedPath(cliPath) };
    const res = await spawnRunAgents(runAgentsPath, args, runEnv);
    const endedAt = nowIso();

    let deltaLog = "";
    if (fs.existsSync(runLogPath)) {
      const fullBuf = fs.readFileSync(runLogPath);
      deltaLog = (fullBuf.length >= logOffsetBefore ? fullBuf.subarray(logOffsetBefore) : fullBuf).toString("utf8");
    }

    let succeededThisPass = 0;
    let failedThisPass = 0;
    let fatalDetected = false;
    let fatalReason = null;

    if (res.interrupted) {
      status = "interrupted";
      stopReason = `シグナル ${res.signal} により中断`;
    }

    const overallFailure = res.code !== 0 && res.code !== 3 ? classifyFailureLabel(deltaLog, res.stderr, res.code) : { fatal: false, label: null };
    if (overallFailure.fatal) {
      fatalDetected = true;
      fatalReason = `${overallFailure.label}: ${(res.stderr || deltaLog).trim().slice(0, 300)}`;
    }

    for (const packet of pending) {
      const replyPath = path.join(opts.repliesDir, `${packet}.txt`);
      const packetLog = extractPacketLogLine(deltaLog, packet);
      const rawErrTail = readRawErrTail(opts.repliesDir, packet);
      if (fs.existsSync(replyPath)) {
        if (!triedAliasesByPacket.has(packet)) triedAliasesByPacket.set(packet, new Set());
        triedAliasesByPacket.get(packet).add(alias);
        const text = fs.readFileSync(replyPath, "utf8");
        const check = detectDisguisedRefusal(text, refusalConfig, upstreamDir);
        if (check.isRefusal) {
          const disguisedDst = path.join(passDir, "raw", `${packet}.disguised-refusal.txt`);
          fs.mkdirSync(path.dirname(disguisedDst), { recursive: true });
          fs.renameSync(replyPath, disguisedDst);
          failedThisPass += 1;
          appendJsonl(attemptsPath, {
            stage: stageName,
            pass: passSeq,
            alias,
            harness: providerCfg.harness,
            model: providerCfg.model,
            effort: effort || null,
            packet,
            started_at: startedAt,
            ended_at: endedAt,
            exit_code: res.code,
            outcome: "refused",
            reason: check.reason,
            raw_path: path.relative(opts.repliesDir, disguisedDst),
          });
          continue;
        }
        succeededThisPass += 1;
        appendJsonl(attemptsPath, {
          stage: stageName,
          pass: passSeq,
          alias,
          harness: providerCfg.harness,
          model: providerCfg.model,
          effort: effort || null,
          packet,
          started_at: startedAt,
          ended_at: endedAt,
          exit_code: res.code,
          outcome: "succeeded",
          reason: check.isThinZero ? "thin_zero_reply" : null,
          raw_path: null,
        });
      } else {
        failedThisPass += 1;
        const classified = res.interrupted
          ? { fatal: false, label: "interrupted" }
          : classifyFailureLabel(packetLog || deltaLog, res.stderr, res.code, rawErrTail);
        if (classified.fatal && !fatalDetected) {
          fatalDetected = true;
          fatalReason = `${classified.label}: ${(packetLog || rawErrTail || res.stderr).trim().slice(0, 300)}`;
        }
        if (!NON_CONSUMING_OUTCOMES.has(classified.label)) {
          if (!triedAliasesByPacket.has(packet)) triedAliasesByPacket.set(packet, new Set());
          triedAliasesByPacket.get(packet).add(alias);
        }
        appendJsonl(attemptsPath, {
          stage: stageName,
          pass: passSeq,
          alias,
          harness: providerCfg.harness,
          model: providerCfg.model,
          effort: effort || null,
          packet,
          started_at: startedAt,
          ended_at: endedAt,
          exit_code: res.code,
          outcome: classified.label,
          reason: res.interrupted ? `シグナル ${res.signal} により中断` : (packetLog || rawErrTail || res.stderr || "no reply").trim().slice(0, 300),
          raw_path: path.relative(opts.repliesDir, path.join(passDir, "raw")),
        });
      }
    }

    snapshotPassArtifacts(opts.repliesDir, passDir, pending);
    passSummaries.push({
      pass: passSeq,
      alias,
      harness: providerCfg.harness,
      model: providerCfg.model,
      effort: effort || null,
      attempted: pending.length,
      succeeded: succeededThisPass,
      failed: failedThisPass,
      exit_code: res.code,
      started_at: startedAt,
      ended_at: endedAt,
    });

    if (res.interrupted) break;

    if (fatalDetected) {
      status = "aborted_fatal";
      stopReason = fatalReason;
      break;
    }

    const remaining = allPackets.filter((name) => !fs.existsSync(path.join(opts.repliesDir, `${name}.txt`)));
    if (remaining.length === 0) {
      status = "completed";
      break;
    }

    const hasNextPass = i + 1 < order.length;
    if (hasNextPass && pending.length > 0) {
      const missingRatio = failedThisPass / pending.length;
      if (failedThisPass >= breakerCfg.min_missing_count && missingRatio >= breakerCfg.max_missing_ratio) {
        status = "circuit_breaker_tripped";
        stopReason = `Pass ${passSeq} (${alias}) の未回答率がしきい値を超過しました (${failedThisPass}/${pending.length} = ${Math.round(missingRatio * 100)}%)`;
        break;
      }
    }
  }

  const remainingFinal = allPackets.filter((name) => !fs.existsSync(path.join(opts.repliesDir, `${name}.txt`)));
  const allAttempts = readJsonl(attemptsPath);
  const exhausted = remainingFinal.map((packet) => ({
    packet,
    stage: stageName,
    attempts: allAttempts.filter((a) => a.packet === packet),
  }));

  if (status === "completed" && exhausted.length > 0) {
    status = "partial";
    stopReason = `${exhausted.length} パケットが全試行モデル（${order.join(" → ")}）で未回答`;
  }

  writeJsonAtomic(exhaustedPath, {
    stage: stageName,
    updated_at: nowIso(),
    status,
    stop_reason: stopReason,
    order,
    exhausted,
  });

  const answeredByProvider = {};
  const thinZeroByPacket = new Map();
  for (const a of allAttempts) {
    if (a.outcome === "succeeded") {
      answeredByProvider[a.alias] = (answeredByProvider[a.alias] || 0) + 1;
      if (a.reason === "thin_zero_reply") {
        thinZeroByPacket.set(a.packet, { packet: a.packet, pass: a.pass, alias: a.alias, model: a.model });
      }
    }
  }

  const ledger = {
    version: 1,
    stage: stageName,
    updated_at: nowIso(),
    status,
    stop_reason: stopReason,
    order,
    total_packets: allPackets.length,
    answered_packets: allPackets.length - remainingFinal.length,
    exhausted_packets: remainingFinal.length,
    answered_by_provider: answeredByProvider,
    thin_zero_packets: [...thinZeroByPacket.values()],
    passes: passSummaries,
  };
  writeJsonAtomic(ledgerPath, ledger);
  return { ledger, exhausted };
}

module.exports = {
  classifyFailureLabel,
  detectDisguisedRefusal,
  listPackets,
  runFallbackPasses,
};
