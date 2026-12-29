"use strict";

const { resolveMaxModels, sha256 } = require("./common.cjs");

const ORDER_SPLIT_RE = /(?:->|→|>|[,\s、])+/;

function sanitizeTerminalText(value) {
  return String(value == null ? "" : value)
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function parseOrder(rawOrder, modelsConfig) {
  const maxAllowed = resolveMaxModels(modelsConfig);
  let items;
  if (Array.isArray(rawOrder)) {
    items = rawOrder;
  } else if (typeof rawOrder === "string") {
    items = rawOrder.split(ORDER_SPLIT_RE);
  } else {
    throw new Error("優先順位が指定されていません（例: astra,neon,opus）");
  }
  const normalized = items.map((x) => String(x || "").trim().toLowerCase()).filter(Boolean);
  if (normalized.length === 0) {
    throw new Error("優先順位に 1 つ以上のモデルを指定してください");
  }
  if (normalized.length > maxAllowed) {
    throw new Error(`優先順位は最大 ${maxAllowed} モデルまで指定できます（指定: ${normalized.length} 件）`);
  }
  const providers = (modelsConfig && modelsConfig.providers) || {};
  const seen = new Set();
  const seenSpecs = new Set();
  for (const alias of normalized) {
    if (!Object.prototype.hasOwnProperty.call(providers, alias)) {
      const valid = Object.keys(providers).join(", ");
      throw new Error(`未知のモデルエイリアスです: ${alias}（利用可能: ${valid}）`);
    }
    if (seen.has(alias)) {
      throw new Error(`モデルエイリアスが重複しています: ${alias}`);
    }
    seen.add(alias);
    const cfg = providers[alias];
    const specKey = `${cfg.harness}:${cfg.model}`;
    if (seenSpecs.has(specKey)) {
      throw new Error(`同一モデル構成（${specKey}）が別名で重複指定されています: ${alias}`);
    }
    seenSpecs.add(specKey);
  }
  const warnings = [];
  for (let i = 1; i < normalized.length; i += 1) {
    const prevVendor = providers[normalized[i - 1]].vendor;
    const currVendor = providers[normalized[i]].vendor;
    if (prevVendor && prevVendor === currVendor) {
      warnings.push(`同一ベンダー（${currVendor}）が連続しています: ${normalized[i - 1]} → ${normalized[i]}`);
    }
  }
  return { order: normalized, warnings };
}

function getProviderIdentity(alias, providerCfg) {
  if (!providerCfg) return null;
  const launcher = providerCfg.launcher ? String(providerCfg.launcher).trim() : null;
  const command = providerCfg.command ? String(providerCfg.command).trim() : null;
  const cli = providerCfg.cli ? String(providerCfg.cli).trim() : null;
  const hasLauncherInfo = Boolean(launcher || command || cli);
  return {
    alias,
    vendor: providerCfg.vendor || null,
    harness: providerCfg.harness || null,
    model: providerCfg.model || null,
    effort: providerCfg.effort || null,
    launcher_digest: hasLauncherInfo
      ? sha256(JSON.stringify([launcher, command, cli])).slice(0, 24)
      : null,
  };
}

function buildProviderIdentities(order, modelsConfig) {
  const providers = (modelsConfig && modelsConfig.providers) || {};
  return (order || []).map((alias) => getProviderIdentity(alias, providers[alias]));
}

function compareProviderIdentities(savedIdentities, order, modelsConfig) {
  const errors = [];
  if (!Array.isArray(savedIdentities)) return errors;
  const current = buildProviderIdentities(order, modelsConfig);
  if (savedIdentities.length !== current.length) {
    errors.push(`承認時のモデル件数（${savedIdentities.length}）と現在の順序（${current.length}）が一致しません`);
    return errors;
  }
  for (let i = 0; i < savedIdentities.length; i += 1) {
    const prev = savedIdentities[i];
    const curr = current[i];
    if (!prev || !curr) {
      errors.push(`位置 ${i + 1} の送信先モデル設定を照合できません`);
      continue;
    }
    const diffs = [];
    for (const key of ["alias", "vendor", "harness", "model", "effort", "launcher_digest"]) {
      if ((prev[key] || null) !== (curr[key] || null)) {
        diffs.push(key === "launcher_digest" ? "launcher/cli" : `${key}: ${prev[key] || "なし"} → ${curr[key] || "なし"}`);
      }
    }
    if (diffs.length > 0) {
      errors.push(`${prev.alias}: 承認時の送信先設定から変更されています（${diffs.join(", ")}）`);
    }
  }
  return errors;
}

function normalizeDefaultOrder(modelsConfig) {
  const warnings = [];
  const providers = (modelsConfig && modelsConfig.providers) || {};
  const raw = modelsConfig && modelsConfig.default_order;
  if (!Array.isArray(raw)) {
    warnings.push("設定の default_order が配列ではありません（推奨順を無効化しました）");
    return { defaultOrder: [], warnings };
  }
  const seen = new Set();
  const seenSpecs = new Set();
  const valid = [];
  for (const item of raw) {
    const alias = String(item || "").trim().toLowerCase();
    if (!alias) continue;
    if (!Object.prototype.hasOwnProperty.call(providers, alias)) {
      warnings.push(`default_order に未知のモデルエイリアスが含まれているため除外しました: ${sanitizeTerminalText(alias)}`);
      continue;
    }
    const cfg = providers[alias];
    if (cfg.harness === "command") {
      warnings.push(`default_order の command ハーネスは推奨順の対象外です: ${alias}`);
      continue;
    }
    if (seen.has(alias)) {
      warnings.push(`default_order に重複エイリアスが含まれているため除外しました: ${alias}`);
      continue;
    }
    const specKey = `${cfg.harness}:${cfg.model}`;
    if (seenSpecs.has(specKey)) {
      warnings.push(`default_order に同一モデル構成（${specKey}）が重複しているため除外しました: ${alias}`);
      continue;
    }
    seen.add(alias);
    seenSpecs.add(specKey);
    valid.push(alias);
  }
  const maxModels = resolveMaxModels(modelsConfig);
  if (valid.length > maxModels) {
    warnings.push(`default_order の件数（${valid.length}）が上限（${maxModels}）を超えています（利用可能候補から上位 ${maxModels} 件を採用します）`);
  }
  return { defaultOrder: valid, warnings };
}

function classifyCandidateStatus(alias, cfg, diag, opts = {}) {
  if (opts.skipLogin) {
    return {
      status: "unverified",
      selectable: false,
      inRecommended: false,
      needsSelfTest: false,
      detail: "認証確認がスキップされました",
      caveat: null,
    };
  }
  const login = (diag && diag.login) || { status: "unknown", detail: "認証状態不明" };
  const selfTest = (diag && diag.self_test) || { status: "not_run", entry: null };
  const caveat = selfTest.entry && selfTest.entry.caveat ? selfTest.entry.caveat : null;

  if (login.status !== "logged_in") {
    const hint = cfg && cfg.login_hint ? `（${cfg.login_hint}）` : "";
    const detail = login.detail && login.detail !== "OK"
      ? login.detail
      : `未ログインまたは利用不可${hint}`;
    return {
      status: "unavailable",
      selectable: false,
      inRecommended: false,
      needsSelfTest: false,
      detail,
      caveat: null,
    };
  }
  if (selfTest.status === "failed") {
    return {
      status: "self_test_failed",
      selectable: false,
      inRecommended: false,
      needsSelfTest: true,
      detail: `self-test 失敗（sao doctor --self-test --providers ${alias} で再検証してください）`,
      caveat: null,
    };
  }
  if (selfTest.status === "passed") {
    return {
      status: "ready",
      selectable: true,
      inRecommended: true,
      needsSelfTest: false,
      detail: "検証済み",
      caveat,
    };
  }
  const reasonLabel = selfTest.status === "stale" ? "要再検証 (stale)" : "未実行 (not_run)";
  return {
    status: "needs_self_test",
    selectable: true,
    inRecommended: true,
    needsSelfTest: true,
    detail: `要 self-test: ${reasonLabel}`,
    caveat: null,
  };
}

function buildOrderSelection(modelsConfig, providersDiag, opts = {}) {
  const maxModels = resolveMaxModels(modelsConfig);
  const providersCfg = (modelsConfig && modelsConfig.providers) || {};
  const skipLogin = Boolean(opts.skipLogin);
  const upstreamReady = opts.upstreamReady !== false;

  const { defaultOrder, warnings } = normalizeDefaultOrder(modelsConfig);
  const orderWarnings = [...warnings];

  const orderedAliases = [];
  const seen = new Set();
  for (const alias of defaultOrder) {
    if (Object.prototype.hasOwnProperty.call(providersCfg, alias) && !seen.has(alias)) {
      seen.add(alias);
      orderedAliases.push(alias);
    }
  }
  for (const alias of Object.keys(providersCfg)) {
    if (!seen.has(alias) && providersCfg[alias] && providersCfg[alias].harness !== "command") {
      seen.add(alias);
      orderedAliases.push(alias);
    }
  }

  const candidates = orderedAliases.map((alias, idx) => {
    const cfg = providersCfg[alias];
    const diag = (providersDiag && providersDiag[alias]) || {};
    const classified = classifyCandidateStatus(alias, cfg, diag, { skipLogin });
    return {
      index: idx + 1,
      alias,
      display_name: cfg.display_name || alias,
      vendor: cfg.vendor || "unknown",
      harness: cfg.harness,
      model: cfg.model,
      login_status: (diag.login && diag.login.status) || "unknown",
      login_hint: cfg.login_hint || null,
      self_test_status: (diag.self_test && diag.self_test.status) || "not_run",
      status: classified.status,
      selectable: classified.selectable,
      needs_self_test: classified.needsSelfTest,
      detail: classified.detail,
      caveat: classified.caveat,
    };
  });

  const candidateByAlias = new Map(candidates.map((c) => [c.alias, c]));
  let recommendedOrder = [];
  let fallbackCandidates = [];

  if (!upstreamReady) {
    orderWarnings.push("upstream が未準備のため推奨順を確定できません");
  } else if (skipLogin) {
    orderWarnings.push("--skip-login が指定されたため推奨順を確定しません");
  } else {
    recommendedOrder = defaultOrder
      .filter((alias) => {
        const c = candidateByAlias.get(alias);
        return Boolean(c && c.selectable);
      })
      .slice(0, maxModels);

    if (recommendedOrder.length > 0) {
      const verified = parseOrder(recommendedOrder, modelsConfig);
      recommendedOrder = verified.order;
      orderWarnings.push(...verified.warnings);
    } else {
      fallbackCandidates = candidates
        .filter((c) => c.selectable && !defaultOrder.includes(c.alias))
        .map((c) => c.alias);
    }
  }

  const needsSelfTest = recommendedOrder.filter((alias) => {
    const c = candidateByAlias.get(alias);
    return Boolean(c && c.needs_self_test);
  });

  return {
    max_models: maxModels,
    default_order: defaultOrder,
    recommended_order: recommendedOrder,
    fallback_candidates: fallbackCandidates,
    needs_self_test: needsSelfTest,
    order_candidates: candidates,
    order_warnings: orderWarnings,
  };
}

function parseInteractiveOrderInput(rawInput, selection, modelsConfig) {
  const trimmed = String(rawInput == null ? "" : rawInput).trim();
  if (!trimmed) {
    return {
      action: "empty",
      error: "入力が空です。r（推奨順）、番号（例: 1,2）、別名（例: astra,opus）、または q（中止）を入力してください",
    };
  }
  const lower = trimmed.toLowerCase();
  if (lower === "q" || lower === "quit" || lower === "exit") {
    return { action: "cancel" };
  }
  if (lower === "r" || lower === "recommended") {
    if (!selection || !Array.isArray(selection.recommended_order) || selection.recommended_order.length === 0) {
      return {
        action: "invalid",
        error: "現在利用可能な推奨順がありません。利用可能な候補を番号または別名で指定するか、q で中止してください",
      };
    }
    const parsed = parseOrder(selection.recommended_order, modelsConfig);
    return { action: "order", order: parsed.order, warnings: parsed.warnings };
  }

  const stripped = trimmed.replace(/^order\s*=\s*/i, "").trim();
  const tokens = stripped.split(ORDER_SPLIT_RE).filter(Boolean);
  if (tokens.length === 0) {
    return { action: "invalid", error: "モデルを 1 件以上指定してください" };
  }

  const allNumeric = tokens.every((t) => /^\d+$/.test(t));
  const anyNumeric = tokens.some((t) => /^\d+$/.test(t));
  if (anyNumeric && !allNumeric) {
    return { action: "invalid", error: "番号とモデル別名は混在させずに、どちらか一方の形式で指定してください" };
  }

  const candidates = (selection && selection.order_candidates) || [];
  let aliases;
  if (allNumeric) {
    aliases = [];
    for (const tok of tokens) {
      const idx = Number(tok);
      if (!Number.isInteger(idx) || idx < 1 || idx > candidates.length) {
        return {
          action: "invalid",
          error: `候補番号が範囲外です: ${tok}（1〜${candidates.length} の番号を指定してください）`,
        };
      }
      aliases.push(candidates[idx - 1].alias);
    }
  } else {
    aliases = tokens.map((t) => t.toLowerCase());
  }

  let parsed;
  try {
    parsed = parseOrder(aliases, modelsConfig);
  } catch (err) {
    return { action: "invalid", error: err.message };
  }

  const candidateByAlias = new Map(candidates.map((c) => [c.alias, c]));
  for (const alias of parsed.order) {
    const c = candidateByAlias.get(alias);
    if (!c) {
      return { action: "invalid", error: `${alias} は対話選択の対象外です` };
    }
    if (!c.selectable) {
      return { action: "invalid", error: `${alias} は選択できません（${c.detail}）` };
    }
  }

  return { action: "order", order: parsed.order, warnings: parsed.warnings };
}

module.exports = {
  ORDER_SPLIT_RE,
  buildOrderSelection,
  buildProviderIdentities,
  compareProviderIdentities,
  getProviderIdentity,
  normalizeDefaultOrder,
  parseInteractiveOrderInput,
  parseOrder,
  sanitizeTerminalText,
};
