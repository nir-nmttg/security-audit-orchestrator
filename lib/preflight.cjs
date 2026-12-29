"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");
const {
  HARD_MAX_MODELS,
  findRepoRoot,
  getCliVersion,
  getGitInfo,
  loadConfig,
  verifyManagedUpstream,
} = require("./common.cjs");
const {
  checkProviderLogin,
  checkSelfTestCacheEntry,
  resolveProviderCli,
} = require("./doctor.cjs");
const { parseOrder } = require("./order.cjs");

const SECRET_FILE_PATTERNS = [
  /(^|\/)\.env(?:\.[^/]+)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /(^|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$/i,
  /(^|\/)[^/]*(?:secret|credential|service[-_]?account)[^/]*\.json$/i,
];

const SAFE_EXAMPLE_ENV = /(^|\/)\.env\.(?:example|sample|template|dist)$/i;
const IGNORED_TREE_SKIP = /(^|\/)(?:node_modules|\.venv|venv|__pycache__|dist|build|\.git)(\/|$)/;

function scanSecretFiles(targetDir, scopes = [], warningsOut = null) {
  const dir = path.resolve(targetDir);
  const hits = new Set();

  const gitTracked = childProcess.spawnSync("git", ["-C", dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    encoding: "utf8",
    timeout: 15000,
    maxBuffer: 16 * 1024 * 1024,
  });

  let files = [];
  if (gitTracked.status === 0) {
    files.push(...gitTracked.stdout.split("\0").filter(Boolean));
    // Exclude large dependency/build trees at the git pathspec level so maxBuffer/timeout is not hit
    const gitIgnored = childProcess.spawnSync(
      "git",
      [
        "-C",
        dir,
        "ls-files",
        "-z",
        "--others",
        "--ignored",
        "--exclude-standard",
        "--",
        ".",
        ":(exclude,glob)**/node_modules/**",
        ":(exclude,glob)**/.venv/**",
        ":(exclude,glob)**/venv/**",
        ":(exclude,glob)**/__pycache__/**",
        ":(exclude,glob)**/dist/**",
        ":(exclude,glob)**/build/**",
      ],
      {
        encoding: "utf8",
        timeout: 15000,
        maxBuffer: 16 * 1024 * 1024,
      }
    );
    if (gitIgnored.status === 0) {
      for (const f of gitIgnored.stdout.split("\0").filter(Boolean)) {
        if (!IGNORED_TREE_SKIP.test(f)) files.push(f);
      }
    } else if (Array.isArray(warningsOut)) {
      warningsOut.push("注意: .gitignore 済みファイルの秘密ファイル検査を完了できませんでした（大規模ディレクトリまたはタイムアウト）");
    }
  } else {
    const skip = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"]);
    const walk = (cur, relBase) => {
      if (files.length > 50000) return;
      let entries;
      try {
        entries = fs.readdirSync(cur, { withFileTypes: true });
      } catch {
        return;
      }
      for (const e of entries) {
        if (skip.has(e.name)) continue;
        const rel = relBase ? `${relBase}/${e.name}` : e.name;
        if (e.isDirectory()) walk(path.join(cur, e.name), rel);
        else if (e.isFile()) files.push(rel);
      }
    };
    walk(dir, "");
  }

  const normalizedScopes = (scopes || [])
    .map((s) => String(s || "").replace(/^\.\//, "").replace(/\/+$/, ""))
    .filter((s) => s && s !== ".");

  for (const rel of files) {
    if (normalizedScopes.length > 0) {
      const inScope = normalizedScopes.some((sc) => rel === sc || rel.startsWith(`${sc}/`));
      if (!inScope) continue;
    }
    if (SAFE_EXAMPLE_ENV.test(rel)) continue;
    if (SECRET_FILE_PATTERNS.some((re) => re.test(rel))) {
      hits.add(rel);
    }
  }
  return [...hits].sort();
}

function runPreflight(opts) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const errors = [];
  const warnings = [];

  if (!opts.targetDir) {
    return { ok: false, errors: ["監査対象ディレクトリ（--repo）を指定してください"], warnings };
  }
  const targetPath = path.resolve(opts.targetDir);
  if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isDirectory()) {
    return { ok: false, errors: [`監査対象ディレクトリが存在しません: ${targetPath}`], warnings };
  }

  let parsedOrder;
  try {
    parsedOrder = parseOrder(opts.order, modelsConfig);
    warnings.push(...parsedOrder.warnings);
  } catch (err) {
    return { ok: false, errors: [err.message], warnings };
  }

  const upstreamCheck = verifyManagedUpstream(repoRoot);
  const upstreamCommit = upstreamCheck.upstreamCommit || "unknown";
  if (!upstreamCheck.ok) {
    errors.push(...upstreamCheck.errors);
  }

  const providerDetails = {};
  const needsSelfTestEntries = [];
  for (const alias of parsedOrder.order) {
    const cfg = modelsConfig.providers[alias];
    if (cfg.harness === "command") {
      providerDetails[alias] = {
        harness: cfg.harness,
        model: cfg.model,
        cli_path: "command",
        login: { status: "skipped", detail: "command harness" },
        self_test: { status: "skipped" },
      };
      continue;
    }
    const cliPath = resolveProviderCli(cfg);
    const cliVersion = getCliVersion(cliPath) || "unknown";
    if (!cliPath) {
      errors.push(`${alias}: CLI (${cfg.cli}) が見つかりません`);
    }
    const login = opts.skipLoginCheck
      ? { status: "skipped", detail: "skipped" }
      : checkProviderLogin(alias, cfg, cliPath);
    if (!opts.skipLoginCheck && login.status !== "logged_in") {
      errors.push(`${alias}: 認証・モデル確認に失敗しました (${login.status}: ${login.detail})`);
    }
    const selfTest = opts.skipSelfTestCheck
      ? { status: "skipped" }
      : checkSelfTestCacheEntry(alias, cfg, cliVersion, upstreamCommit);
    if (!opts.skipSelfTestCheck && selfTest.status !== "passed") {
      needsSelfTestEntries.push({ alias, status: selfTest.status });
    }
    providerDetails[alias] = {
      harness: cfg.harness,
      model: cfg.model,
      cli_path: cliPath,
      cli_version: cliVersion,
      login,
      self_test: selfTest,
    };
  }
  if (needsSelfTestEntries.length > 0) {
    const providerArg = needsSelfTestEntries.map((e) => e.alias).join(",");
    for (const entry of needsSelfTestEntries) {
      errors.push(
        `${entry.alias}: --self-test 未通過または要再検証 (${entry.status})。先に \`sao doctor --self-test --providers ${providerArg}\` を実行してください`
      );
    }
  }

  const gitInfo = getGitInfo(targetPath);
  const userScopes = Array.isArray(opts.scope) ? opts.scope.filter(Boolean) : [];
  let effectiveScope = [...userScopes];
  if (gitInfo.isGit && gitInfo.relativeScope) {
    if (userScopes.length === 0) {
      effectiveScope = [gitInfo.relativeScope];
      warnings.push(`サブディレクトリ（${gitInfo.relativeScope}）が指定されたため、監査範囲を ${gitInfo.relativeScope} 配下のみに自動制限しました`);
    } else {
      effectiveScope = userScopes.map((s) => {
        const clean = String(s).replace(/^\.\//, "");
        return clean.startsWith(`${gitInfo.relativeScope}/`) || clean === gitInfo.relativeScope
          ? clean
          : `${gitInfo.relativeScope}/${clean}`;
      });
    }
  }

  if (!gitInfo.isGit) {
    warnings.push("監査対象は Git リポジトリではありません（SHA 固定リンク・Issue 自動対象特定は無効になります）");
  } else if (gitInfo.dirty) {
    warnings.push("監査対象に未コミットの変更があります（SHA 固定リンクと行番号がずれる可能性があります）");
  }

  const secretFiles = scanSecretFiles(gitInfo.root, effectiveScope, warnings);
  if (secretFiles.length > 0) {
    warnings.push(
      `監査対象（.gitignore 済みローカルファイル含む）に秘密情報を含む可能性のあるファイルが ${secretFiles.length} 件あります（クラウド LLM 送信前に確認してください）: ${secretFiles.slice(0, 10).join(", ")}${secretFiles.length > 10 ? " ..." : ""}`
    );
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    target: gitInfo,
    effective_scope: effectiveScope,
    order: parsedOrder.order,
    secret_files: secretFiles,
    providers: providerDetails,
    upstream_commit: upstreamCommit,
  };
}

module.exports = {
  HARD_MAX_MODELS,
  parseOrder,
  runPreflight,
  scanSecretFiles,
};
