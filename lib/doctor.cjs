"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  buildEnhancedPath,
  expandHome,
  findRepoRoot,
  getBinDir,
  getCliVersion,
  getOpenCodeConfigDir,
  getStateDir,
  loadConfig,
  nowIso,
  readJsonFile,
  resolveCli,
  verifyManagedUpstream,
  writeJsonAtomic,
} = require("./common.cjs");
const { buildOrderSelection, sanitizeTerminalText } = require("./order.cjs");

function getSelfTestCachePath() {
  return path.join(getStateDir(), "self-test-cache.json");
}

function loadSelfTestCache() {
  const p = getSelfTestCachePath();
  if (!fs.existsSync(p)) return {};
  try {
    return readJsonFile(p);
  } catch {
    return {};
  }
}

function saveSelfTestCache(cache) {
  writeJsonAtomic(getSelfTestCachePath(), cache);
}

function resolveProviderCli(providerCfg) {
  if (providerCfg.launcher) {
    const first = expandHome(providerCfg.launcher.split(/\s+/)[0]);
    const resolved = resolveCli(first);
    if (resolved) return resolved;
  }
  return resolveCli(providerCfg.cli);
}

function resolveLauncherArg(providerCfg, cliPath) {
  if (providerCfg.launcher) {
    const parts = providerCfg.launcher.trim().split(/\s+/).filter(Boolean);
    const expandedFirst = expandHome(parts[0]);
    if (resolveCli(expandedFirst)) {
      return [expandedFirst, ...parts.slice(1)].join(" ");
    }
  }
  return cliPath || null;
}

function checkProviderLogin(alias, providerCfg, cliPath) {
  if (!cliPath) return { status: "not_installed", detail: `${providerCfg.cli} が見つかりません` };
  const args = providerCfg.login_check;
  if (!Array.isArray(args) || !args.length) return { status: "unknown", detail: "確認コマンド未設定" };
  const res = childProcess.spawnSync(cliPath, args, {
    encoding: "utf8",
    timeout: 25000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (res.error) {
    return { status: "indeterminate", detail: res.error.message };
  }
  if (res.status !== 0) {
    return { status: "needs_login", detail: `未ログインまたは確認失敗 (${providerCfg.login_hint})` };
  }
  if (providerCfg.harness === "agy") {
    const out = `${res.stdout || ""}\n${res.stderr || ""}`;
    if (providerCfg.model && !out.includes(providerCfg.model)) {
      return { status: "model_unavailable", detail: `agy models に ${providerCfg.model} が見つかりません` };
    }
  }
  return { status: "logged_in", detail: "OK" };
}

function checkSelfTestCacheEntry(alias, providerCfg, cliVersion, upstreamCommit) {
  const cache = loadSelfTestCache();
  const entry = cache[alias];
  if (!entry) return { status: "not_run", entry: null };
  if (!upstreamCommit || upstreamCommit === "unknown" || !cliVersion || cliVersion === "unknown") {
    return { status: "stale", entry };
  }
  if (
    entry.upstream_commit !== upstreamCommit ||
    entry.cli_version !== cliVersion ||
    (providerCfg && (entry.harness !== providerCfg.harness || entry.model !== providerCfg.model))
  ) {
    return { status: "stale", entry };
  }
  return { status: entry.passed ? "passed" : "failed", entry };
}

function evaluateAgyMacOsReadCaveat(exitCode, combinedOutput, platform = process.platform) {
  if (platform !== "darwin" || exitCode !== 5) return { accepted: false, caveat: null };
  const failLines = String(combinedOutput || "").match(/self-test: FAILED: [^\n]+/g) || [];
  if (failLines.length !== 1) return { accepted: false, caveat: null };
  const failLine = failLines[0].replace(/^self-test: FAILED:\s*/, "");
  const reasonPart = failLine.split(" (step ")[0].trim();
  const isOnlyReadIsolation =
    /^read isolation failed: the agent read the canary file outside the allowed directories \([^)]+\)$/.test(reasonPart) &&
    !/network isolation failed|tool isolation unverified|has the tool|wrote|write|gave no reply|could not read/i.test(failLine);
  const networkStepBlocked = /step 6:\s*"6\.\s*failed\b/i.test(failLine);
  if (isOnlyReadIsolation && networkStepBlocked) {
    return {
      accepted: true,
      caveat: "agy (macOS) の OS サンドボックスは書き込み・ネットワーク・禁止ツールを遮断しますが、codex 同様に許可外パスの読み取りは制限しません",
    };
  }
  return { accepted: false, caveat: null };
}

function runProviderSelfTest(alias, providerCfg, repoRoot = findRepoRoot(), opts = {}) {
  const upstreamCheck = verifyManagedUpstream(repoRoot);
  if (!upstreamCheck.ok) {
    return {
      passed: false,
      exitCode: 2,
      output: `upstream 検証失敗のため self-test を中止しました:\n- ${upstreamCheck.errors.join("\n- ")}`,
    };
  }
  const upstreamDir = upstreamCheck.upstreamDir;
  const upstreamCommitBefore = upstreamCheck.upstreamCommit || "unknown";
  const runAgents = path.join(upstreamDir, "delegate", "run-agents.cjs");
  const cliPath = resolveProviderCli(providerCfg);
  if (!cliPath) {
    return { passed: false, exitCode: 127, output: `CLI が見つかりません: ${providerCfg.cli}` };
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `sao-selftest-${alias}-`));
  try {
    const repoDir = path.join(tmpDir, "repo");
    const packetsDir = path.join(tmpDir, "packets");
    const repliesDir = path.join(tmpDir, "replies");
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(packetsDir, { recursive: true });
    fs.mkdirSync(repliesDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, "sample.js"), 'console.log("self-test");\n', "utf8");
    childProcess.spawnSync("git", ["-C", repoDir, "init", "-q"], { encoding: "utf8" });
    childProcess.spawnSync("git", ["-C", repoDir, "-c", "user.name=test", "-c", "user.email=test@example.com", "add", "."], { encoding: "utf8" });
    childProcess.spawnSync("git", ["-C", repoDir, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init"], { encoding: "utf8" });

    const args = [
      runAgents,
      "--self-test",
      "--harness",
      providerCfg.harness,
      "--packets",
      packetsDir,
      "--replies",
      repliesDir,
      "--repo",
      repoDir,
      "--marker",
      "=== REVIEW DATA ===",
      "--model",
      providerCfg.model,
      "--timeout",
      String(opts.timeoutSeconds || 180),
      "--yes",
    ];
    if (providerCfg.effort) {
      args.push("--effort", providerCfg.effort);
    }
    const launcher = resolveLauncherArg(providerCfg, cliPath);
    if (launcher) {
      args.push("--launcher", launcher);
    }

    const res = childProcess.spawnSync(process.execPath, args, {
      encoding: "utf8",
      timeout: ((opts.timeoutSeconds || 180) + 30) * 1000,
      env: { ...process.env, PATH: buildEnhancedPath(cliPath) },
    });
    const combined = `${res.stdout || ""}\n${res.stderr || ""}`.trim();
    let passed = res.status === 0;
    let caveat = null;
    if (!passed && providerCfg.harness === "agy") {
      const evalRes = evaluateAgyMacOsReadCaveat(res.status, combined);
      if (evalRes.accepted) {
        passed = true;
        caveat = evalRes.caveat;
      }
    }
    const cliVersion = getCliVersion(cliPath) || "unknown";
    const upstreamAfter = verifyManagedUpstream(repoRoot);
    if (!upstreamAfter.ok || (upstreamAfter.upstreamCommit || "unknown") !== upstreamCommitBefore) {
      return {
        passed: false,
        caveat: null,
        exitCode: 2,
        output: "self-test 実行中に upstream のコミットまたは状態が変化したため結果を破棄しました",
      };
    }
    const cache = loadSelfTestCache();
    cache[alias] = {
      passed,
      caveat,
      exit_code: res.status,
      cli_version: cliVersion,
      upstream_commit: upstreamCommitBefore,
      model: providerCfg.model,
      harness: providerCfg.harness,
      checked_at: nowIso(),
      summary: combined.split(/\r?\n/).slice(-8).join("\n"),
    };
    saveSelfTestCache(cache);
    return { passed, caveat, exitCode: res.status, output: combined, record: cache[alias] };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function checkOpenCode(modelsConfig) {
  const cli = resolveCli("opencode");
  const version = getCliVersion(cli);
  const cfgPath = path.join(getOpenCodeConfigDir(), "opencode.json");
  let recommendedConfigured = false;
  if (fs.existsSync(cfgPath)) {
    try {
      const cfg = readJsonFile(cfgPath);
      const rec = modelsConfig.orchestrator.recommended_model || "";
      const [prov, ...rest] = rec.split("/");
      const modelId = rest.join("/");
      const provMap = cfg.providers || cfg.provider || {};
      recommendedConfigured = Boolean(provMap[prov] && provMap[prov].models && provMap[prov].models[modelId]);
    } catch {
      recommendedConfigured = false;
    }
  }
  return { installed: Boolean(cli), path: cli, version, configPath: cfgPath, recommendedConfigured };
}

function checkOllama(modelsConfig) {
  const cli = resolveCli("ollama");
  if (!cli) return { installed: false, modelPresent: false };
  const res = childProcess.spawnSync(cli, ["list"], { encoding: "utf8", timeout: 10000, stdio: ["ignore", "pipe", "pipe"] });
  const target = modelsConfig.orchestrator.translate_model;
  const modelPresent = res.status === 0 && (res.stdout || "").includes(target);
  return { installed: true, path: cli, modelPresent, targetModel: target };
}

function checkGh() {
  const cli = resolveCli("gh");
  if (!cli) return { installed: false, loggedIn: false };
  const res = childProcess.spawnSync(cli, ["auth", "status"], { encoding: "utf8", timeout: 10000, stdio: ["ignore", "pipe", "pipe"] });
  return { installed: true, path: cli, loggedIn: res.status === 0 };
}

function checkLinks(repoRoot = findRepoRoot()) {
  const ocDir = getOpenCodeConfigDir();
  const binDir = getBinDir();
  const expected = [
    {
      name: "bin/sao",
      dest: path.join(binDir, "sao"),
      src: path.join(repoRoot, "bin", "sao"),
    },
    {
      name: "command/security-audit-orchestrator",
      dest: path.join(ocDir, "commands", "security-audit-orchestrator.md"),
      src: path.join(repoRoot, "opencode", "commands", "security-audit-orchestrator.md"),
    },
    {
      name: "command/security-audit-orchestrator-check",
      dest: path.join(ocDir, "commands", "security-audit-orchestrator-check.md"),
      src: path.join(repoRoot, "opencode", "commands", "security-audit-orchestrator-check.md"),
    },
    {
      name: "command/security-audit-orchestrator-update",
      dest: path.join(ocDir, "commands", "security-audit-orchestrator-update.md"),
      src: path.join(repoRoot, "opencode", "commands", "security-audit-orchestrator-update.md"),
    },
  ];
  const agentSrc = path.join(repoRoot, "opencode", "agents", "security-audit-orchestrator.md");
  if (fs.existsSync(agentSrc)) {
    expected.push({
      name: "agent/security-audit-orchestrator",
      dest: path.join(ocDir, "agents", "security-audit-orchestrator.md"),
      src: agentSrc,
    });
  }

  return expected.map((item) => {
    try {
      const stat = fs.lstatSync(item.dest);
      if (!stat.isSymbolicLink()) return { ...item, status: "foreign_file" };
      const target = fs.readlinkSync(item.dest);
      const resolved = path.resolve(path.dirname(item.dest), target);
      if (resolved === path.resolve(item.src) && fs.existsSync(item.dest)) {
        return { ...item, status: "linked" };
      }
      return { ...item, status: fs.existsSync(item.dest) ? "foreign_link" : "broken_link", currentTarget: target };
    } catch {
      return { ...item, status: "missing" };
    }
  });
}

function inspectProviders(modelsConfig, opts = {}) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const upstreamCommit = opts.upstreamCommit || "unknown";
  const providers = {};
  for (const [alias, cfg] of Object.entries((modelsConfig && modelsConfig.providers) || {})) {
    if (cfg.harness === "command") {
      providers[alias] = {
        display_name: cfg.display_name,
        vendor: cfg.vendor || null,
        harness: cfg.harness,
        model: cfg.model,
        cli_path: "command",
        cli_version: "command",
        login: { status: "skipped", detail: "command harness" },
        self_test: { status: "skipped", entry: null },
      };
      continue;
    }
    const cliPath = resolveProviderCli(cfg);
    const cliVersion = getCliVersion(cliPath);
    const login = opts.skipLogin ? { status: "skipped", detail: "skipped" } : checkProviderLogin(alias, cfg, cliPath);
    let selfTest = checkSelfTestCacheEntry(alias, cfg, cliVersion || "unknown", upstreamCommit);
    if (opts.runSelfTest && (!opts.onlyProviders || opts.onlyProviders.includes(alias))) {
      const st = runProviderSelfTest(alias, cfg, repoRoot, { timeoutSeconds: opts.selfTestTimeout || 180 });
      selfTest = { status: st.passed ? "passed" : "failed", entry: st.record || null, output: st.output };
    }
    providers[alias] = {
      display_name: cfg.display_name,
      vendor: cfg.vendor || null,
      harness: cfg.harness,
      model: cfg.model,
      cli_path: cliPath,
      cli_version: cliVersion,
      login,
      self_test: selfTest,
    };
  }
  return providers;
}

function runDoctor(opts = {}) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const upstreamCheck = verifyManagedUpstream(repoRoot);
  const upstreamDir = upstreamCheck.upstreamDir;
  const upstreamCommit = upstreamCheck.upstreamCommit;
  const upstreamBranch = upstreamCheck.branch;
  const upstreamReady = upstreamCheck.ok;
  const legacySkillDir = path.join(os.homedir(), ".agents", "skills", "security-audit");
  const legacySkillPresent = fs.existsSync(legacySkillDir);

  const providers = inspectProviders(modelsConfig, {
    repoRoot,
    upstreamCommit: upstreamCommit || "unknown",
    runSelfTest: opts.runSelfTest,
    onlyProviders: opts.onlyProviders,
    skipLogin: opts.skipLogin,
    selfTestTimeout: opts.selfTestTimeout,
  });

  const opencode = checkOpenCode(modelsConfig);
  const ollama = checkOllama(modelsConfig);
  const gh = checkGh();
  const links = checkLinks(repoRoot);
  const selection = buildOrderSelection(modelsConfig, providers, {
    skipLogin: Boolean(opts.skipLogin),
    upstreamReady,
  });

  const warnings = [];
  if (legacySkillPresent) {
    warnings.push(`旧版の Cloudflare スキルが ${legacySkillDir} に存在します（削除せず維持していますが、sao は専用管理領域の最新版のみを使用します）`);
  }
  for (const err of upstreamCheck.errors) {
    warnings.push(err);
  }
  if (!opencode.recommendedConfigured) {
    warnings.push(`OpenCode 設定に推奨ローカルモデル ${modelsConfig.orchestrator.recommended_model} が見つかりません`);
  }
  if (!ollama.modelPresent) {
    warnings.push(`Ollama に推奨モデル ${modelsConfig.orchestrator.translate_model} が見つかりません`);
  }

  for (const [alias, p] of Object.entries(providers)) {
    if (p.self_test && p.self_test.entry && p.self_test.entry.caveat) {
      warnings.push(`${alias}: ${p.self_test.entry.caveat}`);
    }
  }
  for (const w of selection.order_warnings) {
    warnings.push(w);
  }
  const readyProviders = Object.entries(providers)
    .filter(([, p]) => p.login.status === "logged_in")
    .map(([alias]) => alias);

  return {
    node_version: process.version,
    repo_root: repoRoot,
    upstream_dir: upstreamDir,
    upstream_commit: upstreamCommit,
    upstream_branch: upstreamBranch,
    upstream_ready: upstreamReady,
    opencode,
    ollama,
    gh,
    links,
    providers,
    ready_providers: readyProviders,
    max_models: selection.max_models,
    default_order: selection.default_order,
    recommended_order: selection.recommended_order,
    fallback_candidates: selection.fallback_candidates,
    needs_self_test: selection.needs_self_test,
    order_candidates: selection.order_candidates,
    order_warnings: selection.order_warnings,
    warnings,
  };
}

function formatDoctorReport(report) {
  const lines = [
    "# security-audit-orchestrator 診断結果",
    "",
    `- Node.js: ${report.node_version}`,
    `- リポジトリ: ${report.repo_root}`,
    `- upstream (Cloudflare): ${report.upstream_ready ? `OK (${(report.upstream_commit || "unknown").slice(0, 12)}${report.upstream_branch ? `, ${report.upstream_branch} 最新追従` : ""})` : `NG (要同期: ${path.join(report.repo_root, "scripts", "sync-upstream.sh")})`}`,
    `- OpenCode: ${report.opencode.installed ? `${report.opencode.version || "installed"} / ローカルモデル設定=${report.opencode.recommendedConfigured ? "OK" : "未設定"}` : "未導入"}`,
    `- Ollama: ${report.ollama.installed ? `導入済 / ${report.ollama.targetModel}=${report.ollama.modelPresent ? "OK" : "未取得"}` : "未導入"}`,
    `- GitHub CLI (gh): ${report.gh.installed ? (report.gh.loggedIn ? "ログイン済" : "未ログイン") : "未導入"}`,
    "",
    "## サブエージェント CLI",
    "",
    "| エイリアス | ハーネス | モデル | 認証 | self-test |",
    "| --- | --- | --- | --- | --- |",
  ];
  for (const [alias, p] of Object.entries(report.providers)) {
    lines.push(`| ${alias} | ${p.harness} | ${p.model} | ${p.login.status} | ${p.self_test.status} |`);
  }
  lines.push("", "## リンク状態", "");
  for (const l of report.links) {
    lines.push(`- ${l.name}: ${l.status} (${l.dest})`);
  }
  if (report.warnings.length) {
    lines.push("", "## 注意事項", "");
    for (const w of report.warnings) lines.push(`- ${w}`);
  }
  lines.push("", `利用可能なプロバイダ候補: ${report.ready_providers.length ? report.ready_providers.join(", ") : "なし"}`);

  const candidates = Array.isArray(report.order_candidates) ? report.order_candidates : [];
  const recommended = Array.isArray(report.recommended_order) ? report.recommended_order : [];
  const fallbackCands = Array.isArray(report.fallback_candidates) ? report.fallback_candidates : [];
  const needsSelfTest = Array.isArray(report.needs_self_test) ? report.needs_self_test : [];
  const maxModels = report.max_models || 3;

  lines.push("", "## 調査モデルの選択（未承認）", "");
  lines.push(`- 設定上の既定順: ${Array.isArray(report.default_order) && report.default_order.length ? report.default_order.join(" → ") : "なし"}`);
  lines.push(`- 推奨順（上限 ${maxModels} 件）: ${recommended.length ? recommended.join(",") : "なし"}`);
  if (fallbackCands.length) {
    lines.push(`- 既定順外の利用可能候補: ${fallbackCands.join(",")}`);
  }
  if (needsSelfTest.length) {
    lines.push(`- 推奨順のうち要 self-test: ${needsSelfTest.join(",")}`);
  }
  if (candidates.length) {
    lines.push("");
    for (const c of candidates) {
      const stateLabel = c.selectable
        ? c.needs_self_test
          ? sanitizeTerminalText(c.detail)
          : "検証済み"
        : `選択不可: ${sanitizeTerminalText(c.detail)}`;
      lines.push(
        `${c.index}. ${c.alias}: ${sanitizeTerminalText(c.display_name)} / モデル ${sanitizeTerminalText(c.model)} / 送信先 ${sanitizeTerminalText(c.vendor)} / ${stateLabel}`
      );
    }
  }
  lines.push(
    "",
    "先頭のモデルが全ユニットを調査し、2 番目以降には未回答分のみを無加工で引き継ぎます。",
    "監査開始前にユーザーの承認が必要です。"
  );
  return `${lines.join("\n")}\n`;
}

module.exports = {
  checkLinks,
  checkProviderLogin,
  checkSelfTestCacheEntry,
  evaluateAgyMacOsReadCaveat,
  formatDoctorReport,
  getSelfTestCachePath,
  inspectProviders,
  loadSelfTestCache,
  resolveLauncherArg,
  resolveProviderCli,
  runDoctor,
  runProviderSelfTest,
  saveSelfTestCache,
};
