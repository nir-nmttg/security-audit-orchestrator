"use strict";

const fs = require("fs");
const path = require("path");
const {
  categoryFingerprintMarker,
  findRepoRoot,
  findingIdsMarker,
  loadConfig,
  nowIso,
  readJsonFile,
  redactSecretsInText,
  sha256,
  slugify,
  writeFileAtomic,
  writeJsonAtomic,
} = require("./common.cjs");
const { translateFindings } = require("./translate.cjs");

const SEVERITY_JA = {
  critical: "緊急 (critical)",
  high: "高 (high)",
  medium: "中 (medium)",
  low: "低 (low)",
};

function normalizeSingleLine(text) {
  return String(text || "").replace(/[\r\n]+/g, " ").trim();
}

function normalizeCategoryKey(rawCategory, categoriesConfig) {
  const raw = String(rawCategory || "other").toLowerCase().trim();
  const labels = (categoriesConfig && categoriesConfig.category_labels_ja) || {};
  if (labels[raw]) return raw;
  const mappings = [
    [/sql[-_\s]?inj|sqli/, "sql-injection"],
    [/cmd|command[-_\s]?inj|os[-_\s]?command|rce/, "command-injection"],
    [/xss|cross[-_\s]?site[-_\s]?script/, "xss"],
    [/csrf|cross[-_\s]?site[-_\s]?request/, "csrf"],
    [/ssrf|server[-_\s]?side[-_\s]?request/, "ssrf"],
    [/path[-_\s]?trav|directory[-_\s]?trav|zip[-_\s]?slip/, "path-traversal"],
    [/inj/, "injection"],
    [/authz|access[-_\s]?control|idor|priv|perm|rbac|acl/, "access-control"],
    [/authn|auth|session|jwt|token|oauth|login|password/, "authn"],
    [/crypto|cipher|hash|hmac|sign|random|tls|cert/, "crypto"],
    [/secret|key|credential|hardcoded/, "secrets"],
    [/deserial|prototype[-_\s]?pollut/, "deserialization"],
    [/race|toctou|lifecycle|revok|expir|replay/, "race-condition"],
    [/dos|redos|exhaust|unbounded|rate[-_\s]?limit|memory/, "dos"],
    [/dep|supply|package|lockfile/, "supply-chain"],
    [/config|header|cors|cookie|default|csp/, "config"],
    [/leak|expos|disclos|pii|tenant|isolat/, "data-exposure"],
  ];
  for (const [re, key] of mappings) {
    if (re.test(raw)) return key;
  }
  return "other";
}

function componentPrefix(filePath, depth = 1) {
  const clean = String(filePath || "").replace(/^\.\//, "").replace(/^\/+/, "");
  const parts = clean.split("/").filter(Boolean);
  if (parts.length <= 1) return "root";
  const dirParts = parts.slice(0, -1);
  if (dirParts.length >= 2 && /^(src|lib|app|packages|services)$/.test(dirParts[0])) {
    return dirParts.slice(0, Math.min(dirParts.length, depth + 1)).join("/");
  }
  return dirParts.slice(0, Math.min(dirParts.length, depth)).join("/");
}

function severityRankOf(severity, categoriesConfig) {
  const table = (categoriesConfig && categoriesConfig.severity_rank) || { critical: 4, high: 3, medium: 2, low: 1 };
  return table[String(severity || "").toLowerCase()] || 0;
}

function maxSeverity(findings, categoriesConfig) {
  let best = "low";
  let bestRank = 0;
  for (const f of findings) {
    const r = severityRankOf(f.severity, categoriesConfig);
    if (r > bestRank) {
      bestRank = r;
      best = f.severity || "low";
    }
  }
  return best;
}

function chunkBucket(bucket, maxPerCat, categoriesConfig) {
  const sorted = [...bucket.findings].sort(
    (a, b) => severityRankOf(b.severity, categoriesConfig) - severityRankOf(a.severity, categoriesConfig) || String(a.id).localeCompare(String(b.id))
  );
  if (sorted.length <= maxPerCat) return [{ ...bucket, findings: sorted }];
  const out = [];
  for (let idx = 0; idx < sorted.length; idx += maxPerCat) {
    const part = Math.floor(idx / maxPerCat) + 1;
    out.push({
      ...bucket,
      component: `${bucket.component} (part-${part})`,
      findings: sorted.slice(idx, idx + maxPerCat),
    });
  }
  return out;
}

function categorizeFindings(findings, categoriesConfig) {
  const maxPerCat = Number(categoriesConfig && categoriesConfig.max_findings_per_category) || 8;
  const mergeLowSingletons = categoriesConfig ? categoriesConfig.merge_low_singletons !== false : true;
  const labelsJa = (categoriesConfig && categoriesConfig.category_labels_ja) || {};

  const initialBuckets = new Map();
  for (const f of findings) {
    const catKey = normalizeCategoryKey(f.category, categoriesConfig);
    const comp = componentPrefix(f.file, 1);
    const key = `${catKey}::${comp}`;
    if (!initialBuckets.has(key)) {
      initialBuckets.set(key, { catKey, component: comp, findings: [], mergedLow: false });
    }
    initialBuckets.get(key).findings.push(f);
  }

  // Split oversized buckets by deeper directory prefix, then chunk deterministically if still oversized
  const splitBuckets = [];
  for (const bucket of initialBuckets.values()) {
    if (bucket.findings.length <= maxPerCat) {
      splitBuckets.push(bucket);
      continue;
    }
    const subMap = new Map();
    for (const f of bucket.findings) {
      const subComp = componentPrefix(f.file, 2);
      if (!subMap.has(subComp)) subMap.set(subComp, []);
      subMap.get(subComp).push(f);
    }
    for (const [subComp, list] of subMap.entries()) {
      splitBuckets.push(...chunkBucket({ catKey: bucket.catKey, component: subComp, findings: list, mergedLow: false }, maxPerCat, categoriesConfig));
    }
  }

  // Optionally merge low-severity singleton buckets in the same component, then re-apply maxPerCat cap
  let finalBuckets = splitBuckets;
  if (mergeLowSingletons) {
    const kept = [];
    const lowByComp = new Map();
    for (const b of splitBuckets) {
      if (b.findings.length === 1 && b.findings[0].severity === "low") {
        if (!lowByComp.has(b.component)) lowByComp.set(b.component, []);
        lowByComp.get(b.component).push(b);
      } else {
        kept.push(b);
      }
    }
    for (const [comp, list] of lowByComp.entries()) {
      if (list.length === 1) {
        kept.push(list[0]);
      } else {
        const merged = {
          catKey: "low-misc",
          component: comp,
          findings: list.flatMap((x) => x.findings),
          mergedLow: true,
        };
        kept.push(...chunkBucket(merged, maxPerCat, categoriesConfig));
      }
    }
    finalBuckets = kept;
  }

  finalBuckets.sort((a, b) => {
    const sa = severityRankOf(maxSeverity(a.findings, categoriesConfig), categoriesConfig);
    const sb = severityRankOf(maxSeverity(b.findings, categoriesConfig), categoriesConfig);
    if (sb !== sa) return sb - sa;
    if (b.findings.length !== a.findings.length) return b.findings.length - a.findings.length;
    return `${a.component}:${a.catKey}`.localeCompare(`${b.component}:${b.catKey}`);
  });

  return finalBuckets.map((b, idx) => {
    const sortedFindings = [...b.findings].sort(
      (x, y) => severityRankOf(y.severity, categoriesConfig) - severityRankOf(x.severity, categoriesConfig) || String(x.file).localeCompare(String(y.file)) || (x.line || 0) - (y.line || 0)
    );
    const topSev = maxSeverity(sortedFindings, categoriesConfig);
    const catLabelJa = b.mergedLow ? "その他（低重要度まとめ）" : labelsJa[b.catKey] || b.catKey;
    const slug = `${String(idx + 1).padStart(2, "0")}-${slugify(`${b.component}-${b.catKey}`)}`;
    const stableFiles = [...new Set(sortedFindings.map((f) => f.file))].sort();
    const fingerprint = sha256(
      JSON.stringify({ category: b.catKey, component: b.component, mergedLow: Boolean(b.mergedLow), files: stableFiles })
    ).slice(0, 16);
    return {
      index: idx + 1,
      slug,
      filename: `${slug}.md`,
      category_key: b.catKey,
      category_label_ja: catLabelJa,
      component: b.component,
      max_severity: topSev,
      fingerprint,
      title_ja: `[${topSev}] ${catLabelJa}（${b.component}）`,
      finding_ids: sortedFindings.map((f) => f.id),
      findings: sortedFindings,
    };
  });
}

function statusBadgeJa(finding) {
  if (finding.check && finding.check.verdict === "confirmed") return "確定 (second check confirmed)";
  if (finding.check && finding.check.verdict === "unclear") return "要検証 (second check unclear)";
  if (finding.holds_if) return "条件付き・要検証";
  return "未再検証 (unit/pass finding)";
}

function codeRefText(finding, gitMeta) {
  const loc = `${finding.file}:${finding.line}`;
  if (gitMeta && gitMeta.githubHost && gitMeta.githubRepo && gitMeta.commit) {
    const cleanPath = String(finding.file || "").replace(/^\.\//, "").replace(/^\/+/, "");
    const url = `https://${gitMeta.githubHost}/${gitMeta.githubRepo}/blob/${gitMeta.commit}/${cleanPath}#L${finding.line || 1}`;
    return `[${loc}](${url})`;
  }
  return `\`${loc}\``;
}

function renderCategoryMarkdown(cat, translationsMap, meta) {
  const lines = [
    `# ${cat.title_ja}`,
    "",
    `- カテゴリ: ${cat.category_label_ja} (\`${cat.category_key}\`)`,
    `- 対象コンポーネント: \`${cat.component}\``,
    `- 最高重要度: ${SEVERITY_JA[cat.max_severity] || cat.max_severity}`,
    `- 所見件数: ${cat.findings.length} 件`,
    `- 監査対象コミット: \`${meta.commit || "不明"}\``,
    `- カテゴリ識別子: \`${cat.fingerprint}\``,
    "",
    "## 所見一覧",
    "",
    "| ID | 重要度 | 状態 | 箇所 | 概要 |",
    "| --- | --- | --- | --- | --- |",
  ];

  for (const f of cat.findings) {
    const tr = translationsMap.get(f.id);
    const titleJa = normalizeSingleLine(redactSecretsInText((tr && tr.fields && tr.fields.title) || f.title || ""));
    const suffix = tr && !tr.translated ? "（未翻訳）" : "";
    lines.push(`| \`${f.id}\` | \`${f.severity}\` | ${statusBadgeJa(f)} | \`${f.file}:${f.line}\` | ${titleJa.replace(/\|/g, "\\|")}${suffix} |`);
  }

  lines.push("", "## 詳細と修正方針", "");

  for (const f of cat.findings) {
    const tr = translationsMap.get(f.id);
    const tf = (tr && tr.fields) || {};
    const translated = Boolean(tr && tr.translated);
    const titleJa = normalizeSingleLine(redactSecretsInText(tf.title || f.title || ""));
    lines.push(`### ${f.id}: ${titleJa}${translated ? "" : "（未翻訳）"}`, "");
    lines.push(`- **重要度**: \`${f.severity}\` / **確信度**: \`${f.confidence || "unknown"}\` / **状態**: ${statusBadgeJa(f)}`);
    lines.push(`- **箇所**: ${codeRefText(f, meta.git)}`);
    lines.push(`- **元カテゴリ / 検出工程**: \`${f.category || "unknown"}\` / \`${f.step || "unit review"}\``);
    if (tf.holds_if || f.holds_if) lines.push(`- **成立条件**: ${redactSecretsInText(tf.holds_if || f.holds_if)}`);
    if (tf.attacker || f.attacker) lines.push(`- **想定攻撃者**: ${redactSecretsInText(tf.attacker || f.attacker)}`);
    if (tf.path || f.path) lines.push(`- **到達経路**: ${redactSecretsInText(tf.path || f.path)}`);
    if (tf.missing_control || f.missing_control) lines.push(`- **不足している防御制御**: ${redactSecretsInText(tf.missing_control || f.missing_control)}`);
    if (tf.impact || f.impact) lines.push(`- **影響**: ${redactSecretsInText(tf.impact || f.impact)}`);
    if (tf.fix || f.fix) lines.push(`- **推奨修正方針**: ${redactSecretsInText(tf.fix || f.fix)}`);
    lines.push("", "<details>", "<summary>英語原文（検証用・原本保持）</summary>", "");
    lines.push(`- **Title**: ${normalizeSingleLine(redactSecretsInText(f.title || ""))}`);
    lines.push(`- **Location**: \`${f.file}:${f.line}\``);
    if (f.impact) lines.push(`- **Impact**: ${redactSecretsInText(f.impact)}`);
    if (f.fix) lines.push(`- **Fix**: ${redactSecretsInText(f.fix)}`);
    lines.push("", "</details>", "");
  }

  lines.push(
    "## 対応完了チェックリスト",
    "",
    ...cat.findings.map((f) => `- [ ] \`${f.id}\` (\`${f.file}:${f.line}\`) の原因を確認し、修正と回帰テストを追加する`),
    "",
    categoryFingerprintMarker(cat.fingerprint),
    findingIdsMarker(cat.finding_ids),
    ""
  );
  return lines.join("\n");
}

function renderExhaustedMarkdown(exhaustedRecords, thinZeroRecords, gaps) {
  const lines = [
    "# 未調査ユニット・要再確認一覧",
    "",
    "> ここに掲載されたユニットは調査が完了していないか、極端に短い「所見なし」応答だったため、**問題なし（Clean）とは判断できません**。人手での確認または再調査を行ってください。",
    "",
  ];

  if (exhaustedRecords.length) {
    lines.push("## 選択した全モデルで未回答となったパケット", "");
    lines.push("| 工程 | パケット | 試行履歴（モデル別） |");
    lines.push("| --- | --- | --- |");
    for (const item of exhaustedRecords) {
      const hist = (item.attempts || [])
        .map((a) => `Pass${a.pass}:${a.alias}(${a.outcome})`)
        .join(" → ");
      lines.push(`| \`${item.stage || "review"}\` | \`${item.packet}\` | ${hist || "記録なし"} |`);
    }
    lines.push("");
  }

  if (thinZeroRecords.length) {
    lines.push("## 所見 0 件かつ極端に短い応答（要再確認）", "");
    for (const t of thinZeroRecords) {
      lines.push(`- \`${t.packet}\` (Pass ${t.pass} / ${t.alias} / \`${t.model}\`)`);
    }
    lines.push("");
  }

  if (gaps.length) {
    lines.push("## 監査ギャップ（upstream final-report 由来）", "");
    for (const g of gaps) lines.push(`- ${g}`);
    lines.push("");
  }

  return lines.join("\n");
}

function renderSummaryMarkdown(ctx) {
  const { finalData, categories, unitLedger, exhaustedAll, thinZeroAll, translationStats, meta } = ctx;
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of finalData.findings || []) {
    if (sevCounts[f.severity] !== undefined) sevCounts[f.severity] += 1;
  }

  const lines = [
    "# セキュリティ監査 調査結果サマリ（日本語報告）",
    "",
    `- **実行 ID**: \`${meta.runId}\``,
    `- **監査対象**: \`${meta.repoDir}\`（コミット: \`${meta.commit || "不明"}\`）`,
    `- **監査ステータス**: \`${finalData.status || "unknown"}\`${exhaustedAll.length ? `（未調査パケット ${exhaustedAll.length} 件あり）` : ""}`,
    `- **生成日時**: ${nowIso()}`,
    `- **優先順位**: ${(meta.order || []).join(" → ") || "未記録"}`,
    "",
    "## カバレッジとモデル別完了内訳",
    "",
    `- ユニット合計: ${finalData.coverage ? finalData.coverage.units_total : (unitLedger ? unitLedger.total_packets : 0)}`,
    `- レビュー完了ユニット: ${finalData.coverage ? finalData.coverage.units_reviewed : (unitLedger ? unitLedger.answered_packets : 0)}`,
    `- 選択全モデル停止（未調査）パケット: ${exhaustedAll.length}`,
  ];

  if (unitLedger && unitLedger.answered_by_provider) {
    const breakdown = Object.entries(unitLedger.answered_by_provider)
      .map(([alias, count]) => `${alias}: ${count}件`)
      .join(" / ");
    lines.push(`- モデル別回答内訳（ユニットレビュー）: ${breakdown || "なし"}`);
  }
  lines.push(
    `- 翻訳状況: 翻訳済 ${translationStats.translated + translationStats.cached} 件（新規 ${translationStats.translated} / キャッシュ ${translationStats.cached}） / 未翻訳（英語併記） ${translationStats.untranslated} 件`,
    "",
    "## 所見サマリ",
    "",
    "| 重要度 | 件数 |",
    "| --- | ---: |",
    `| critical | ${sevCounts.critical} |`,
    `| high | ${sevCounts.high} |`,
    `| medium | ${sevCounts.medium} |`,
    `| low | ${sevCounts.low} |`,
    `| **合計** | **${(finalData.findings || []).length}** |`,
    "",
    `- プリミティブ（単独では悪用不可な弱点）: ${(finalData.primitives || []).length} 件`,
    `- 外部確認事項（デプロイ設定・他サービス依存）: ${(finalData.open || []).length} 件`,
    `- 棄却 / セキュリティ対象外: ${(finalData.refuted || []).length} 件`,
    "",
    "## 対応カテゴリ別マークダウン一覧（1 ファイル = 1 対応単位 / Issue 候補）",
    ""
  );

  if (categories.length === 0) {
    lines.push("確定・報告対象の所見はありませんでした。", "");
  } else {
    lines.push("| # | ファイル | 最高重要度 | 件数 | タイトル |");
    lines.push("| ---: | --- | --- | ---: | --- |");
    for (const c of categories) {
      lines.push(`| ${c.index} | [categories/${c.filename}](categories/${c.filename}) | \`${c.max_severity}\` | ${c.findings.length} | ${c.title_ja} |`);
    }
    lines.push("");
  }

  if (exhaustedAll.length || thinZeroAll.length || (finalData.gaps && finalData.gaps.length)) {
    lines.push(
      "## 未調査・ギャップ（要確認）",
      "",
      `詳細は [90-未調査ユニット.md](90-未調査ユニット.md) を参照してください（未調査パケット: ${exhaustedAll.length} 件、極短ゼロ応答: ${thinZeroAll.length} 件、ギャップ: ${(finalData.gaps || []).length} 件）。`,
      ""
    );
  }

  if ((finalData.open || []).length) {
    lines.push("## 外部確認事項（上位 10 件）", "");
    for (const o of finalData.open.slice(0, 10)) {
      lines.push(`- ${o.finding ? `\`${o.finding}\`: ` : ""}${redactSecretsInText(o.decides || o.claim || "")}`);
    }
    lines.push("");
  }

  return lines.join("\n");
}

function parseFindingTableRows(markdownText) {
  const rows = [];
  let inTable = false;
  for (const line of String(markdownText || "").split(/\r?\n/)) {
    if (line.trim() === "## 所見一覧") {
      inTable = true;
      continue;
    }
    if (inTable && line.startsWith("## ")) {
      break;
    }
    if (!inTable) continue;
    const m = /^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*[^|]*\|\s*`([^`]+)`\s*\|/.exec(line);
    if (m) {
      rows.push({ id: m[1], severity: m[2], location: m[3] });
    }
  }
  return rows;
}

function verifyReportIntegrity(sourceFindings, categories, catDir) {
  const errors = [];
  const expected = new Map();
  for (const f of sourceFindings) {
    expected.set(f.id, f);
  }

  const seenCount = new Map();
  for (const cat of categories) {
    const mdPath = path.join(catDir, cat.filename);
    if (!fs.existsSync(mdPath)) {
      errors.push(`カテゴリ Markdown が存在しません: ${mdPath}`);
      continue;
    }
    const content = fs.readFileSync(mdPath, "utf8");
    const parsedRows = parseFindingTableRows(content);
    if (parsedRows.length !== cat.findings.length) {
      errors.push(`${cat.filename} の所見テーブル行数（${parsedRows.length}）が期待件数（${cat.findings.length}）と一致しません`);
    }
    for (const row of parsedRows) {
      seenCount.set(row.id, (seenCount.get(row.id) || 0) + 1);
      const orig = expected.get(row.id);
      if (!orig) {
        errors.push(`原本に存在しない所見 ID が ${cat.filename} に混入しています: ${row.id}`);
        continue;
      }
      if (row.severity !== orig.severity) {
        errors.push(`ID ${row.id} の重要度不一致（期待: ${orig.severity}, 実際: ${row.severity}）`);
      }
      const expectedLoc = `${orig.file}:${orig.line}`;
      if (row.location !== expectedLoc) {
        errors.push(`ID ${row.id} の箇所不一致（期待: ${expectedLoc}, 実際: ${row.location}）`);
      }
    }
  }

  for (const id of expected.keys()) {
    const count = seenCount.get(id) || 0;
    if (count !== 1) {
      errors.push(`所見 ID ${id} の出現回数が不正です（期待: 1, 実際: ${count}）`);
    }
  }
  return { ok: errors.length === 0, errors };
}

function collectExhaustedAndThin(runDir) {
  const exhaustedAll = [];
  const thinZeroAll = [];
  const candidates = ["results", "check-verdicts", "cross-unit-replies"];
  for (const sub of candidates) {
    const exhPath = path.join(runDir, sub, "exhausted.json");
    if (fs.existsSync(exhPath)) {
      try {
        const data = readJsonFile(exhPath);
        if (Array.isArray(data.exhausted)) exhaustedAll.push(...data.exhausted);
      } catch {
        // ignore
      }
    }
    const ledgerPath = path.join(runDir, sub, "fallback-ledger.json");
    if (fs.existsSync(ledgerPath)) {
      try {
        const data = readJsonFile(ledgerPath);
        if (Array.isArray(data.thin_zero_packets)) thinZeroAll.push(...data.thin_zero_packets);
      } catch {
        // ignore
      }
    }
  }
  return { exhaustedAll, thinZeroAll };
}

async function generateJapaneseReport(opts) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const categoriesConfig = opts.categoriesConfig || loadConfig("categories", repoRoot);
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const runDir = path.resolve(opts.runDir);
  const outDir = opts.outDir ? path.resolve(opts.outDir) : path.join(runDir, "ja-report");

  const finalPath = path.join(runDir, "final.json");
  const unitFindingsPath = path.join(runDir, "report", "findings.json");
  let finalData;
  let fromPartialFallback = false;
  if (fs.existsSync(finalPath)) {
    finalData = readJsonFile(finalPath);
  } else if (fs.existsSync(unitFindingsPath)) {
    fromPartialFallback = true;
    const unit = readJsonFile(unitFindingsPath);
    finalData = {
      status: "incomplete",
      commit: unit.commit || null,
      coverage: {
        units_reviewed: (unit.summary && unit.summary.units && unit.summary.units.reviewed) || 0,
        units_total: (unit.summary && unit.summary.units && unit.summary.units.total) || 0,
      },
      findings: unit.findings || [],
      primitives: [],
      open: unit.open || [],
      refuted: [],
      gaps: ["final.json が未生成のため report/findings.json（途中結果）から生成しました。後続チェックが完了していません。"],
    };
  } else {
    throw new Error(`監査結果（final.json / report/findings.json）が見つかりません: ${runDir}`);
  }

  const statePath = path.join(runDir, "state.json");
  const state = fs.existsSync(statePath) ? readJsonFile(statePath) : {};
  const unitLedgerPath = path.join(runDir, "results", "fallback-ledger.json");
  const unitLedger = fs.existsSync(unitLedgerPath) ? readJsonFile(unitLedgerPath) : null;
  const { exhaustedAll, thinZeroAll } = collectExhaustedAndThin(runDir);

  const findings = Array.isArray(finalData.findings) ? finalData.findings : [];
  const categories = categorizeFindings(findings, categoriesConfig);

  const trRes = await translateFindings(findings, {
    cacheDir: path.join(outDir, "translations"),
    ollamaBaseUrl: modelsConfig.orchestrator.ollama_base_url,
    model: modelsConfig.orchestrator.translate_model,
    timeoutSeconds: modelsConfig.orchestrator.translate_timeout_seconds,
    skipTranslate: opts.skipTranslate,
    translatorFn: opts.translatorFn,
  });

  const meta = {
    runId: state.run_id || path.basename(runDir),
    repoDir: state.repo_dir || opts.repoDir || "",
    commit: finalData.commit || (state.git && state.git.commit) || null,
    order: state.order || (unitLedger && unitLedger.order) || [],
    git: state.git || null,
  };

  // Stage category Markdown files in a temp directory and verify integrity BEFORE touching existing categories/
  const catDir = path.join(outDir, "categories");
  const stageDir = path.join(outDir, `.categories.stage.${process.pid}.${Date.now()}`);
  fs.mkdirSync(stageDir, { recursive: true });
  try {
    for (const cat of categories) {
      const md = renderCategoryMarkdown(cat, trRes.translations, meta);
      writeFileAtomic(path.join(stageDir, cat.filename), md);
    }

    const integrity = verifyReportIntegrity(findings, categories, stageDir);
    if (!integrity.ok) {
      throw new Error(`日本語レポート整合性検証に失敗しました:\n- ${integrity.errors.join("\n- ")}`);
    }

    fs.mkdirSync(catDir, { recursive: true });
    // Remove only previously manifest-managed files so unrelated user files in categories/ are never deleted
    const prevManifestPath = path.join(outDir, "manifest.json");
    const newNames = new Set(categories.map((c) => c.filename));
    if (fs.existsSync(prevManifestPath)) {
      try {
        const prev = readJsonFile(prevManifestPath);
        for (const oldCat of prev.categories || []) {
          if (oldCat.filename && !newNames.has(oldCat.filename)) {
            fs.rmSync(path.join(catDir, oldCat.filename), { force: true });
          }
        }
      } catch {
        // ignore corrupted prior manifest
      }
    }
    for (const cat of categories) {
      fs.renameSync(path.join(stageDir, cat.filename), path.join(catDir, cat.filename));
    }

    const summaryMd = renderSummaryMarkdown({
      finalData,
      categories,
      unitLedger,
      exhaustedAll,
      thinZeroAll,
      translationStats: trRes.stats,
      meta,
    });
    writeFileAtomic(path.join(outDir, "00-概要.md"), summaryMd);

    const exhaustedPath = path.join(outDir, "90-未調査ユニット.md");
    if (exhaustedAll.length || thinZeroAll.length || (finalData.gaps && finalData.gaps.length)) {
      writeFileAtomic(exhaustedPath, renderExhaustedMarkdown(exhaustedAll, thinZeroAll, finalData.gaps || []));
    } else if (fs.existsSync(exhaustedPath)) {
      fs.rmSync(exhaustedPath, { force: true });
    }

    const manifest = {
      version: 1,
      generated_at: nowIso(),
      run_id: meta.runId,
      commit: meta.commit,
      status: finalData.status || "unknown",
      partial_source: fromPartialFallback,
      total_findings: findings.length,
      exhausted_count: exhaustedAll.length,
      thin_zero_count: thinZeroAll.length,
      translation: trRes.stats,
      integrity,
      summary_file: path.join(outDir, "00-概要.md"),
      exhausted_file: fs.existsSync(exhaustedPath) ? exhaustedPath : null,
      categories: categories.map((c) => {
        const filePath = path.join(catDir, c.filename);
        const bodyHash = sha256(fs.readFileSync(filePath, "utf8"));
        return {
          index: c.index,
          slug: c.slug,
          filename: c.filename,
          path: filePath,
          title: c.title_ja,
          category_key: c.category_key,
          component: c.component,
          max_severity: c.max_severity,
          fingerprint: c.fingerprint,
          finding_ids: c.finding_ids,
          finding_count: c.findings.length,
          body_hash: bodyHash,
        };
      }),
    };
    writeJsonAtomic(path.join(outDir, "manifest.json"), manifest);
    return manifest;
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

module.exports = {
  categorizeFindings,
  componentPrefix,
  generateJapaneseReport,
  normalizeCategoryKey,
  parseFindingTableRows,
  verifyReportIntegrity,
};
