"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");
const {
  nowIso,
  readJsonFile,
  resolveCli,
  scanSecretsInText,
  sha256,
  writeJsonAtomic,
} = require("./common.cjs");
const { isPidAlive } = require("./pipeline.cjs");

const DEFAULT_LABEL = "agent:security-audit";

function runGh(ghPath, args, opts = {}) {
  const res = childProcess.spawnSync(ghPath, args, {
    encoding: "utf8",
    timeout: opts.timeoutMs || 30000,
    maxBuffer: 32 * 1024 * 1024,
    input: opts.input !== undefined ? opts.input : undefined,
    stdio: opts.input !== undefined ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"],
  });
  return {
    status: res.status,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
    error: res.error || null,
  };
}

function parseRepoSpec(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const parts = trimmed.split("/").filter(Boolean);
  if (parts.length === 2) {
    return { host: "github.com", nameWithOwner: `${parts[0]}/${parts[1]}`, issueRepo: `${parts[0]}/${parts[1]}` };
  }
  if (parts.length === 3) {
    return { host: parts[0].toLowerCase(), nameWithOwner: `${parts[1]}/${parts[2]}`, issueRepo: `${parts[0].toLowerCase()}/${parts[1]}/${parts[2]}` };
  }
  return null;
}

function repoScopeKey(targetRepo) {
  return `${targetRepo.host}/${targetRepo.nameWithOwner}`.toLowerCase();
}

function resolveTargetRepo(state, repoOverride) {
  if (repoOverride) {
    const parsed = parseRepoSpec(repoOverride);
    if (!parsed) throw new Error(`--repo の形式が不正です（owner/repo または host/owner/repo）: ${repoOverride}`);
    return parsed;
  }
  if (state && state.git && state.git.githubRepo) {
    const host = (state.git.githubHost || "github.com").toLowerCase();
    return {
      host,
      nameWithOwner: state.git.githubRepo,
      issueRepo: host === "github.com" ? state.git.githubRepo : `${host}/${state.git.githubRepo}`,
    };
  }
  throw new Error("対象 GitHub リポジトリを特定できません。--repo owner/name を明示してください");
}

function verifyRepoSafetyGate(ghPath, targetRepo) {
  const view = runGh(ghPath, [
    "repo",
    "view",
    targetRepo.issueRepo,
    "--json",
    "url,nameWithOwner,visibility,isPrivate,hasIssuesEnabled,isArchived,isFork",
  ]);
  if (view.error || view.status !== 0) {
    throw new Error(`リポジトリ情報の取得に失敗しました (${targetRepo.issueRepo}): ${(view.stderr || (view.error && view.error.message) || "").trim()}`);
  }
  let info;
  try {
    info = JSON.parse(view.stdout);
  } catch {
    throw new Error(`gh repo view の JSON 解析に失敗しました: ${view.stdout.slice(0, 200)}`);
  }

  // Strictly require visibility === "PRIVATE" (reject PUBLIC, INTERNAL, or missing visibility)
  const visibility = String(info.visibility || "").toUpperCase();
  if (visibility !== "PRIVATE" || info.isPrivate === false) {
    throw new Error(
      `安全ゲート拒否: 対象リポジトリ ${info.nameWithOwner || targetRepo.issueRepo} は非公開（PRIVATE）ではありません（visibility=${info.visibility || "unknown"}）。未修正脆弱性の公開漏洩を防ぐため Issue 作成を中止しました`
    );
  }
  if (info.isArchived !== false) {
    throw new Error(`安全ゲート拒否: 対象リポジトリ ${info.nameWithOwner} はアーカイブ済み、または状態を確認できません`);
  }
  if (info.hasIssuesEnabled !== true) {
    throw new Error(`安全ゲート拒否: 対象リポジトリ ${info.nameWithOwner} は Issue 機能が無効です`);
  }

  const warnings = [];
  if (info.isFork === true) {
    warnings.push(`注意: ${info.nameWithOwner} はフォークリポジトリです。送信先が意図どおりか確認してください`);
  }
  return { info, warnings };
}

function fetchExistingIssues(ghPath, targetRepo) {
  const apiArgs = [
    "api",
    "--hostname",
    targetRepo.host,
    "--paginate",
    "--slurp",
    `repos/${targetRepo.nameWithOwner}/issues?state=all&per_page=100`,
  ];
  const res = runGh(ghPath, apiArgs, { timeoutMs: 60000 });
  if (res.error || res.status !== 0) {
    throw new Error(`既存 Issue 一覧の取得に失敗しました: ${(res.stderr || (res.error && res.error.message) || "").trim()}`);
  }
  let pages;
  try {
    pages = JSON.parse(res.stdout);
  } catch {
    throw new Error("既存 Issue 一覧の JSON 解析に失敗しました");
  }
  const flat = Array.isArray(pages) ? pages.flat(Infinity) : [];
  return flat.filter((item) => item && typeof item === "object" && !item.pull_request);
}

function findMatchingIssueByFingerprint(existingIssues, fingerprint) {
  const marker = `<!-- sao:category-fingerprint=${fingerprint} -->`;
  return existingIssues.filter((issue) => typeof issue.body === "string" && issue.body.includes(marker));
}

function extractRecordedFindingIds(issueBody) {
  const m = /<!--\s*sao:finding-ids=([^\s>]+)\s*-->/.exec(String(issueBody || ""));
  if (!m) return new Set();
  return new Set(m[1].split(",").map((x) => x.trim()).filter(Boolean));
}

function ensureLabel(ghPath, targetRepo, labelName) {
  const listRes = runGh(ghPath, [
    "api",
    "--hostname",
    targetRepo.host,
    "--paginate",
    "--slurp",
    `repos/${targetRepo.nameWithOwner}/labels?per_page=100`,
  ]);
  if (listRes.status === 0) {
    try {
      const labels = JSON.parse(listRes.stdout).flat(Infinity);
      if (labels.some((l) => l && l.name === labelName)) return true;
    } catch {
      // fall through
    }
  }
  const createRes = runGh(ghPath, [
    "label",
    "create",
    labelName,
    "--repo",
    targetRepo.issueRepo,
    "--description",
    "Security audit finding generated by security-audit-orchestrator",
    "--color",
    "B60205",
  ]);
  return createRes.status === 0;
}

function computeApprovalToken(planLike) {
  const toCreate = (planLike.items || []).filter((i) => i.action === "create");
  return sha256(
    JSON.stringify({
      host: planLike.target_repo.host,
      repo: planLike.target_repo.nameWithOwner,
      commit: planLike.commit || null,
      items: toCreate.map((i) => [i.fingerprint, i.title, i.actual_body_hash]),
    })
  ).slice(0, 16);
}

function loadIssuesState(runDir) {
  const p = path.join(runDir, "issues-state.json");
  if (!fs.existsSync(p)) return { version: 2, repos: {} };
  try {
    const parsed = readJsonFile(p);
    if (!parsed.repos) parsed.repos = {};
    return parsed;
  } catch {
    return { version: 2, repos: {} };
  }
}

function saveIssuesState(runDir, data) {
  writeJsonAtomic(path.join(runDir, "issues-state.json"), { ...data, updated_at: nowIso() });
}

function acquireIssuesLock(runDir) {
  const lockPath = path.join(runDir, "issues.lock");
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = fs.openSync(lockPath, "wx");
      try {
        fs.writeFileSync(fd, `${JSON.stringify({ pid: process.pid, started_at: nowIso() })}\n`, "utf8");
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
      let pid = null;
      try {
        pid = readJsonFile(lockPath).pid;
      } catch {
        pid = null;
      }
      if (isPidAlive(pid)) {
        throw new Error(`Issue 作成処理が既に PID ${pid} で実行中です`);
      }
      fs.rmSync(lockPath, { force: true });
    }
  }
  throw new Error(`Issue ロック取得に失敗しました: ${lockPath}`);
}

function planIssues(opts) {
  const runDir = path.resolve(opts.runDir);
  const statePath = path.join(runDir, "state.json");
  const manifestPath = path.join(runDir, "ja-report", "manifest.json");
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`日本語レポートの manifest.json が見つかりません: ${manifestPath}`);
  }
  const state = fs.existsSync(statePath) ? readJsonFile(statePath) : {};
  const manifest = readJsonFile(manifestPath);

  const ghPath = opts.ghCli || resolveCli("gh");
  if (!ghPath) throw new Error("gh CLI が見つかりません");

  const targetRepo = resolveTargetRepo(state, opts.repoOverride);
  const { info, warnings } = verifyRepoSafetyGate(ghPath, targetRepo);
  if (manifest.partial_source === true) {
    warnings.push("注意: この日本語レポートは final.json 未生成の途中結果（report/findings.json）から生成されています。監査完走後に再生成することを推奨します");
  }
  const canonicalTarget = {
    host: targetRepo.host,
    nameWithOwner: info.nameWithOwner || targetRepo.nameWithOwner,
    issueRepo: targetRepo.host === "github.com" ? (info.nameWithOwner || targetRepo.nameWithOwner) : `${targetRepo.host}/${info.nameWithOwner || targetRepo.nameWithOwner}`,
  };
  const existingIssues = fetchExistingIssues(ghPath, canonicalTarget);
  const localState = loadIssuesState(runDir);
  const repoLocalItems = localState.repos[repoScopeKey(canonicalTarget)] || {};

  const items = [];
  for (const cat of manifest.categories || []) {
    const mdPath = cat.path;
    if (!fs.existsSync(mdPath)) {
      items.push({ ...cat, action: "skip_missing_file", reason: "Markdown ファイルが存在しません" });
      continue;
    }
    const body = fs.readFileSync(mdPath, "utf8");
    const actualHash = sha256(body);
    if (cat.body_hash && actualHash !== cat.body_hash) {
      items.push({ ...cat, actual_body_hash: actualHash, action: "skip_hash_mismatch", reason: "レポート生成後にファイルが変更されています（再生成が必要）" });
      continue;
    }
    const secretHits = scanSecretsInText(body);
    if (secretHits.length > 0) {
      items.push({
        ...cat,
        action: "skip_secret_blocked",
        reason: `秘密情報パターンを検出したため作成をブロックしました: ${secretHits.join(", ")}`,
      });
      continue;
    }

    const matches = findMatchingIssueByFingerprint(existingIssues, cat.fingerprint);
    if (matches.length > 0) {
      const desc = matches.map((m) => `${m.html_url || `#${m.number}`}(${m.state || "unknown"})`).join(", ");
      const existingFindingIds = new Set();
      for (const m of matches) {
        for (const fid of extractRecordedFindingIds(m.body)) existingFindingIds.add(fid);
      }
      const newIds = (cat.finding_ids || []).filter((id) => !existingFindingIds.has(id));
      let reason = `同一カテゴリ識別子の既存 Issue あり: ${desc}`;
      if (newIds.length > 0) {
        reason += ` ※新規所見IDあり(${newIds.join(",")})・手動確認推奨`;
        warnings.push(`カテゴリ ${cat.slug} は既存 Issue (${desc}) と識別子が一致しますが、未収載の新規所見 ID (${newIds.join(",")}) があります。自動重複作成を避けるためスキップしました`);
      }
      items.push({
        ...cat,
        action: "skip_existing",
        existing_urls: matches.map((m) => m.html_url || `#${m.number}`),
        existing_states: matches.map((m) => m.state),
        new_finding_ids: newIds,
        reason,
      });
      continue;
    }

    const prevLocal = repoLocalItems[cat.fingerprint];
    if (prevLocal && prevLocal.status === "CREATED") {
      items.push({
        ...cat,
        action: "skip_existing",
        existing_urls: prevLocal.url ? [prevLocal.url] : [],
        reason: `ローカル台帳上で作成済み (${prevLocal.url || "URL不明"})`,
      });
      continue;
    }
    if (prevLocal && prevLocal.status === "UNKNOWN") {
      warnings.push(`カテゴリ ${cat.slug} は前回の通信断で UNKNOWN でしたが、GitHub 全件照合で未作成を確認できたため再作成候補に含めました`);
    }

    items.push({
      ...cat,
      actual_body_hash: actualHash,
      action: "create",
      reason: null,
    });
  }

  const plan = {
    version: 2,
    planned_at: nowIso(),
    run_id: manifest.run_id,
    target_repo: canonicalTarget,
    repo_info: info,
    commit: manifest.commit || null,
    warnings,
    counts: {
      total: items.length,
      create: items.filter((i) => i.action === "create").length,
      skip_existing: items.filter((i) => i.action === "skip_existing").length,
      blocked: items.filter((i) => i.action === "skip_secret_blocked" || i.action === "skip_hash_mismatch" || i.action === "skip_missing_file").length,
    },
    items,
  };
  plan.approval_token = computeApprovalToken(plan);
  writeJsonAtomic(path.join(runDir, "issue-plan.json"), plan);
  return plan;
}

function formatIssuePlan(plan) {
  const lines = [
    "# GitHub Issue 作成計画（dry-run）",
    "",
    `- **対象リポジトリ**: \`${plan.target_repo.host}/${plan.target_repo.nameWithOwner}\`（公開範囲: \`${plan.repo_info.visibility || "PRIVATE"}\`）`,
    `- **作成予定**: ${plan.counts.create} 件 / 既存スキップ: ${plan.counts.skip_existing} 件 / ブロック: ${plan.counts.blocked} 件`,
    `- **承認トークン**: \`${plan.approval_token}\``,
    "",
  ];
  for (const w of plan.warnings || []) lines.push(`- 警告: ${w}`);
  if ((plan.warnings || []).length) lines.push("");
  lines.push("| # | 操作 | タイトル | ファイル | 備考 |");
  lines.push("| ---: | --- | --- | --- | --- |");
  for (const item of plan.items) {
    lines.push(`| ${item.index} | \`${item.action}\` | ${item.title} | \`${item.filename}\` | ${item.reason || ""} |`);
  }
  lines.push("");
  if (plan.counts.create > 0) {
    lines.push(`NEXT: ユーザーの最終承認を得てから \`sao issues create --run ${plan.run_id} --confirm-token ${plan.approval_token}\` を実行してください`);
  } else {
    lines.push("NEXT: 新規作成対象の Issue はありません");
  }
  return `${lines.join("\n")}\n`;
}

function createIssues(opts) {
  const runDir = path.resolve(opts.runDir);
  const releaseLock = acquireIssuesLock(runDir);
  try {
    const planPath = path.join(runDir, "issue-plan.json");
    if (!fs.existsSync(planPath)) {
      throw new Error("issue-plan.json が見つかりません。先に `sao issues plan` を実行してください");
    }
    const plan = readJsonFile(planPath);
    const recomputedToken = computeApprovalToken(plan);
    if (!opts.confirmToken || opts.confirmToken !== plan.approval_token || opts.confirmToken !== recomputedToken) {
      throw new Error("承認トークンが一致しないか、計画ファイルが改変されています。`sao issues plan` を再実行してください");
    }

    const ghPath = opts.ghCli || resolveCli("gh");
    if (!ghPath) throw new Error("gh CLI が見つかりません");

    const planRepo = {
      host: String(plan.target_repo.host || "github.com").toLowerCase(),
      nameWithOwner: String(plan.target_repo.nameWithOwner || ""),
      issueRepo:
        String(plan.target_repo.host || "github.com").toLowerCase() === "github.com"
          ? String(plan.target_repo.nameWithOwner || "")
          : `${String(plan.target_repo.host).toLowerCase()}/${String(plan.target_repo.nameWithOwner || "")}`,
    };
    const targetRepo = opts.repoOverride ? parseRepoSpec(opts.repoOverride) : planRepo;
    if (!targetRepo || !targetRepo.nameWithOwner) throw new Error("対象リポジトリが不正です");
    if (
      targetRepo.host !== planRepo.host ||
      targetRepo.nameWithOwner.toLowerCase() !== planRepo.nameWithOwner.toLowerCase()
    ) {
      throw new Error(
        `計画時のリポジトリ（${planRepo.host}/${planRepo.nameWithOwner}）と指定リポジトリ（${targetRepo.host}/${targetRepo.nameWithOwner}）が一致しません`
      );
    }

    // Re-verify safety gate, canonical repository identity (preventing rename/transfer redirection), and existing issues
    const { info: liveInfo } = verifyRepoSafetyGate(ghPath, targetRepo);
    if (liveInfo.nameWithOwner && liveInfo.nameWithOwner.toLowerCase() !== targetRepo.nameWithOwner.toLowerCase()) {
      throw new Error(
        `安全ゲート拒否: 対象リポジトリが改名・移転されています（計画時: ${targetRepo.nameWithOwner}, 現在: ${liveInfo.nameWithOwner}）`
      );
    }
    const existingIssues = fetchExistingIssues(ghPath, targetRepo);
    const localState = loadIssuesState(runDir);
    const scopeKey = repoScopeKey(targetRepo);
    if (!localState.repos[scopeKey]) localState.repos[scopeKey] = {};
    const repoLocalItems = localState.repos[scopeKey];

    let labelEnsured = null;
    const results = [];
    for (const item of plan.items) {
      if (item.action !== "create") {
        results.push({ slug: item.slug, title: item.title, status: item.action, reason: item.reason });
        continue;
      }

      const remoteMatches = findMatchingIssueByFingerprint(existingIssues, item.fingerprint);
      if (remoteMatches.length > 0) {
        const url = remoteMatches[0].html_url || `#${remoteMatches[0].number}`;
        repoLocalItems[item.fingerprint] = { status: "CREATED", url, updated_at: nowIso() };
        saveIssuesState(runDir, localState);
        results.push({ slug: item.slug, title: item.title, status: "skipped_already_exists", url });
        continue;
      }

      if (!fs.existsSync(item.path)) {
        results.push({ slug: item.slug, title: item.title, status: "aborted_missing_file", reason: "Markdown が存在しません" });
        continue;
      }
      const body = fs.readFileSync(item.path, "utf8");
      const currentHash = sha256(body);
      if (currentHash !== item.actual_body_hash) {
        results.push({
          slug: item.slug,
          title: item.title,
          status: "aborted_hash_changed",
          reason: "承認後に本文が変更されたため作成を中止しました",
        });
        continue;
      }
      const secretHits = scanSecretsInText(body);
      if (secretHits.length > 0) {
        results.push({
          slug: item.slug,
          title: item.title,
          status: "aborted_secret_detected",
          reason: `秘密情報パターン検出: ${secretHits.join(", ")}`,
        });
        continue;
      }

      // Ensure label lazily only when an item is actually verified and about to be created
      if (labelEnsured === null) {
        labelEnsured = ensureLabel(ghPath, targetRepo, DEFAULT_LABEL);
      }

      repoLocalItems[item.fingerprint] = {
        status: "CREATING",
        title: item.title,
        body_hash: currentHash,
        started_at: nowIso(),
      };
      saveIssuesState(runDir, localState);

      // Pass the exact verified body string on stdin (--body-file -) to prevent TOCTOU file replacement
      const createArgs = [
        "issue",
        "create",
        "--repo",
        targetRepo.issueRepo,
        "--title",
        item.title,
        "--body-file",
        "-",
      ];
      if (labelEnsured) createArgs.push("--label", DEFAULT_LABEL);

      const res = runGh(ghPath, createArgs, { timeoutMs: 60000, input: body });
      if (res.error || res.status !== 0) {
        const detail = (res.stderr || (res.error && res.error.message) || `exit ${res.status}`).trim();
        const ambiguous = Boolean(res.error) || /timeout|timed out|eof|connection|reset|502|503|504/i.test(detail);
        repoLocalItems[item.fingerprint] = {
          status: ambiguous ? "UNKNOWN" : "FAILED",
          title: item.title,
          body_hash: currentHash,
          error: detail.slice(0, 300),
          updated_at: nowIso(),
        };
        saveIssuesState(runDir, localState);
        results.push({
          slug: item.slug,
          title: item.title,
          status: ambiguous ? "unknown" : "failed",
          reason: detail.slice(0, 300),
        });
        continue;
      }

      const url = res.stdout.trim().split(/\r?\n/).pop() || "";
      repoLocalItems[item.fingerprint] = {
        status: "CREATED",
        title: item.title,
        url,
        body_hash: currentHash,
        created_at: nowIso(),
      };
      saveIssuesState(runDir, localState);
      results.push({ slug: item.slug, title: item.title, status: "created", url });
    }

    return {
      run_id: plan.run_id,
      repo: `${targetRepo.host}/${targetRepo.nameWithOwner}`,
      results,
      counts: {
        created: results.filter((r) => r.status === "created").length,
        skipped: results.filter((r) => r.status.startsWith("skip")).length,
        failed: results.filter((r) => r.status === "failed" || r.status.startsWith("aborted")).length,
        unknown: results.filter((r) => r.status === "unknown").length,
      },
    };
  } finally {
    releaseLock();
  }
}

module.exports = {
  DEFAULT_LABEL,
  computeApprovalToken,
  createIssues,
  formatIssuePlan,
  parseRepoSpec,
  planIssues,
  verifyRepoSafetyGate,
};
