"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { findRepoRoot, writeJsonAtomic } = require("../lib/common.cjs");
const { categorizeFindings, generateJapaneseReport } = require("../lib/report.cjs");

const REPO_ROOT = findRepoRoot(__dirname);

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("categorizeFindings splits oversized buckets and merges low singletons per component", () => {
  const findings = [];
  for (let i = 1; i <= 10; i += 1) {
    findings.push({
      id: `F-auth-${String(i).padStart(2, "0")}`,
      severity: i === 1 ? "high" : "medium",
      confidence: "high",
      category: "access-control",
      file: i <= 5 ? `src/api/users/h${i}.js` : `src/api/admin/h${i}.js`,
      line: i * 10,
      title: `Auth issue ${i}`,
    });
  }
  findings.push(
    { id: "F-low-1", severity: "low", confidence: "high", category: "config", file: "src/billing/a.js", line: 10, title: "Low config" },
    { id: "F-low-2", severity: "low", confidence: "high", category: "dos", file: "src/billing/b.js", line: 20, title: "Low dos" }
  );

  const cats = categorizeFindings(findings, {
    max_findings_per_category: 8,
    merge_low_singletons: true,
    severity_rank: { critical: 4, high: 3, medium: 2, low: 1 },
    category_labels_ja: { "access-control": "認可・アクセス制御", config: "設定", dos: "DoS", other: "その他" },
  });

  // 10 auth findings split across src/api/users (5) and src/api/admin (5), plus 1 merged low bucket in src/billing (2)
  assert.equal(cats.length, 3);
  const allIds = cats.flatMap((c) => c.finding_ids);
  assert.equal(allIds.length, 12);
  assert.equal(new Set(allIds).size, 12);
  assert.ok(cats.some((c) => c.component === "src/billing" && c.finding_ids.length === 2));
});

test("generateJapaneseReport translates, caches, handles failures gracefully, and separates exhausted units", async () => {
  const tmp = makeTempDir("sao-rep-");
  try {
    writeJsonAtomic(path.join(tmp, "state.json"), {
      run_id: "demo-run-01",
      repo_dir: "/tmp/demo",
      order: ["astra", "neon", "opus"],
      git: { githubHost: "github.com", githubRepo: "org/private-app", commit: "abcdef1234567890" },
    });
    writeJsonAtomic(path.join(tmp, "final.json"), {
      version: 1,
      status: "incomplete",
      commit: "abcdef1234567890",
      coverage: { units_reviewed: 2, units_total: 3 },
      findings: [
        {
          id: "F-1111111111",
          step: "unit review",
          severity: "high",
          confidence: "high",
          category: "sql-injection",
          file: "src/db/query.js",
          line: 42,
          title: "SQL injection in user search",
          impact: "Arbitrary database read",
          fix: "Use parameterized queries",
          check: { verdict: "confirmed" },
        },
        {
          id: "F-2222222222",
          step: "unit review",
          severity: "medium",
          confidence: "medium",
          category: "xss",
          file: "src/web/render.js",
          line: 17,
          title: "Reflected XSS in error page",
          impact: "Script execution in victim browser",
          fix: "Escape HTML output",
        },
      ],
      primitives: [],
      open: [{ id: "O-1", decides: "Check WAF rules on /admin" }],
      refuted: [],
      gaps: ["1 units were not reviewed: u003."],
    });
    writeJsonAtomic(path.join(tmp, "results", "fallback-ledger.json"), {
      order: ["astra", "neon", "opus"],
      total_packets: 3,
      answered_packets: 2,
      exhausted_packets: 1,
      answered_by_provider: { astra: 1, neon: 1 },
      thin_zero_packets: [],
    });
    writeJsonAtomic(path.join(tmp, "results", "exhausted.json"), {
      exhausted: [
        {
          packet: "u003",
          stage: "unit-review",
          attempts: [
            { pass: 1, alias: "astra", outcome: "refused" },
            { pass: 2, alias: "neon", outcome: "refused" },
            { pass: 3, alias: "opus", outcome: "refused" },
          ],
        },
      ],
    });

    let callCount = 0;
    const translatorFn = async (finding) => {
      callCount += 1;
      if (finding.id === "F-2222222222") throw new Error("Ollama offline");
      return {
        title: "ユーザー検索におけるSQLインジェクション",
        attacker: "認証済みユーザー",
        path: "search パラメータ",
        missing_control: "バインド変数未使用",
        impact: "任意のDB読み取り",
        fix: "パラメータ化クエリを使用",
        holds_if: "",
      };
    };

    const manifest = await generateJapaneseReport({
      runDir: tmp,
      repoRoot: REPO_ROOT,
      translatorFn,
    });

    assert.equal(manifest.integrity.ok, true);
    assert.equal(manifest.total_findings, 2);
    assert.equal(manifest.categories.length, 2);
    assert.equal(manifest.exhausted_count, 1);
    assert.equal(manifest.translation.translated, 1);
    assert.equal(manifest.translation.untranslated, 1);
    assert.ok(fs.existsSync(manifest.summary_file));
    assert.ok(fs.existsSync(manifest.exhausted_file));

    const summary = fs.readFileSync(manifest.summary_file, "utf8");
    assert.match(summary, /90-未調査ユニット\.md/);
    assert.match(summary, /astra: 1件 \/ neon: 1件/);

    const sqliCat = manifest.categories.find((c) => c.finding_ids.includes("F-1111111111"));
    const sqliMd = fs.readFileSync(sqliCat.path, "utf8");
    assert.match(sqliMd, /ユーザー検索におけるSQLインジェクション/);
    assert.match(sqliMd, /https:\/\/github\.com\/org\/private-app\/blob\/abcdef1234567890\/src\/db\/query\.js#L42/);

    const xssCat = manifest.categories.find((c) => c.finding_ids.includes("F-2222222222"));
    const xssMd = fs.readFileSync(xssCat.path, "utf8");
    assert.match(xssMd, /Reflected XSS in error page（未翻訳）/);

    // Re-run uses translation cache for F-1111111111
    callCount = 0;
    const manifest2 = await generateJapaneseReport({ runDir: tmp, repoRoot: REPO_ROOT, translatorFn });
    assert.equal(callCount, 1); // only failed one retried
    assert.equal(manifest2.translation.cached, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("categorizeFindings chunks >8 merged low singletons and avoids fingerprint collision with other", () => {
  const findings = [
    { id: "F-other-hi", severity: "high", confidence: "high", category: "other", file: "src/app/a.js", line: 1, title: "High other" },
  ];
  const cats10 = ["auth", "xss", "csrf", "ssrf", "crypto", "secrets", "dos", "config", "injection", "supply-chain"];
  cats10.forEach((cat, idx) => {
    findings.push({
      id: `F-low-${idx}`,
      severity: "low",
      confidence: "high",
      category: cat,
      file: "src/app/a.js",
      line: idx + 10,
      title: `Low ${cat}`,
    });
  });
  const result = categorizeFindings(findings, {
    max_findings_per_category: 8,
    merge_low_singletons: true,
    severity_rank: { critical: 4, high: 3, medium: 2, low: 1 },
    category_labels_ja: { other: "その他" },
  });
  assert.ok(result.every((c) => c.finding_ids.length <= 8));
  const fps = result.map((c) => c.fingerprint);
  assert.equal(new Set(fps).size, fps.length);
});

test("verifyReportIntegrity detects swapped severity or missing row", () => {
  const { verifyReportIntegrity } = require("../lib/report.cjs");
  const tmp = makeTempDir("sao-rep-int-");
  try {
    const f1 = { id: "F-1", severity: "high", file: "a.js", line: 1 };
    const f2 = { id: "F-2", severity: "low", file: "b.js", line: 2 };
    // Intentionally swap severities in rendered markdown
    fs.writeFileSync(
      path.join(tmp, "01-test.md"),
      "## 所見一覧\n\n| ID | 重要度 | 状態 | 箇所 | 概要 |\n| --- | --- | --- | --- | --- |\n| `F-1` | `low` | 確定 | `a.js:1` | A |\n| `F-2` | `high` | 確定 | `b.js:2` | B |\n",
      "utf8"
    );
    const res = verifyReportIntegrity([f1, f2], [{ filename: "01-test.md", findings: [f1, f2] }], tmp);
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes("重要度不一致")));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
