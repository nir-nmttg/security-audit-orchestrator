"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { sha256, writeJsonAtomic } = require("../lib/common.cjs");
const { createIssues, planIssues } = require("../lib/issues.cjs");

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeGh(dir, stateFile) {
  const ghPath = path.join(dir, "gh");
  const script = `#!/usr/bin/env node
"use strict";
const fs = require("fs");
const statePath = ${JSON.stringify(stateFile)};
const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
const args = process.argv.slice(2);

if (args[0] === "repo" && args[1] === "view") {
  process.stdout.write(JSON.stringify(state.repoView) + "\\n");
  process.exit(0);
}
if (args[0] === "api") {
  const endpoint = args[args.length - 1];
  if (endpoint.includes("/issues")) {
    process.stdout.write(JSON.stringify([state.issues || []]) + "\\n");
    process.exit(0);
  }
  if (endpoint.includes("/labels")) {
    process.stdout.write(JSON.stringify([state.labels || []]) + "\\n");
    process.exit(0);
  }
}
if (args[0] === "label" && args[1] === "create") {
  state.labels = state.labels || [];
  state.labels.push({ name: args[2] });
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
  process.exit(0);
}
if (args[0] === "issue" && args[1] === "create") {
  const titleIdx = args.indexOf("--title");
  const bodyIdx = args.indexOf("--body-file");
  const title = args[titleIdx + 1];
  const bodySource = args[bodyIdx + 1];
  const body = bodySource === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(bodySource, "utf8");
  state.createCalls = (state.createCalls || 0) + 1;
  if (state.failOnCall && state.createCalls === state.failOnCall) {
    fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
    process.stderr.write(state.failError || "connection reset by peer (502)\\n");
    process.exit(1);
  }
  state.issues = state.issues || [];
  const num = state.issues.length + 1;
  const url = "https://github.com/" + state.repoView.nameWithOwner + "/issues/" + num;
  state.issues.push({ number: num, title, body, state: "open", html_url: url });
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
  process.stdout.write(url + "\\n");
  process.exit(0);
}
process.stderr.write("unhandled gh args: " + args.join(" ") + "\\n");
process.exit(1);
`;
  fs.writeFileSync(ghPath, script, { mode: 0o755 });
  return ghPath;
}

function setupRunWithCategories(tmp, categoriesSpec) {
  const catDir = path.join(tmp, "ja-report", "categories");
  fs.mkdirSync(catDir, { recursive: true });
  writeJsonAtomic(path.join(tmp, "state.json"), {
    run_id: "test-run",
    git: { githubHost: "github.com", githubRepo: "nir-nmttg/private-svc", commit: "1234567890abcdef" },
  });
  const categories = categoriesSpec.map((c, idx) => {
    const filePath = path.join(catDir, `${c.slug}.md`);
    const body = `${c.body}\n<!-- sao:category-fingerprint=${c.fingerprint} -->\n`;
    fs.writeFileSync(filePath, body, "utf8");
    return {
      index: idx + 1,
      slug: c.slug,
      filename: `${c.slug}.md`,
      path: filePath,
      title: c.title,
      fingerprint: c.fingerprint,
      finding_ids: c.finding_ids || ["F-1"],
      finding_count: 1,
      body_hash: sha256(body),
    };
  });
  writeJsonAtomic(path.join(tmp, "ja-report", "manifest.json"), {
    run_id: "test-run",
    commit: "1234567890abcdef",
    categories,
  });
}

test("issues: rejects non-PRIVATE, archived, or issues-disabled repos", () => {
  const tmp = makeTempDir("sao-iss-gate-");
  try {
    setupRunWithCategories(tmp, [{ slug: "01-auth", title: "[high] Auth", fingerprint: "fp1", body: "# Auth" }]);
    const ghState = path.join(tmp, "gh-state.json");
    const gh = makeFakeGh(tmp, ghState);

    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PUBLIC", isPrivate: false, hasIssuesEnabled: true, isArchived: false },
    });
    assert.throws(() => planIssues({ runDir: tmp, ghCli: gh }), /非公開（PRIVATE）ではありません/);

    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "INTERNAL", isPrivate: true, hasIssuesEnabled: true, isArchived: false },
    });
    assert.throws(() => planIssues({ runDir: tmp, ghCli: gh }), /非公開（PRIVATE）ではありません/);

    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: true, isArchived: true },
    });
    assert.throws(() => planIssues({ runDir: tmp, ghCli: gh }), /アーカイブ済み/);

    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: false, isArchived: false },
    });
    assert.throws(() => planIssues({ runDir: tmp, ghCli: gh }), /Issue 機能が無効/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issues: rejects host mismatch between plan and create, and detects tampered plan file", () => {
  const tmp = makeTempDir("sao-iss-host-");
  try {
    setupRunWithCategories(tmp, [{ slug: "01-ok", title: "[high] OK", fingerprint: "fp-ok", body: "# Safe" }]);
    const ghState = path.join(tmp, "gh-state.json");
    const gh = makeFakeGh(tmp, ghState);
    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: true, isArchived: false },
      issues: [],
    });

    const plan = planIssues({ runDir: tmp, repoOverride: "ghe.example.com/nir-nmttg/private-svc", ghCli: gh });
    assert.throws(
      () => createIssues({ runDir: tmp, confirmToken: plan.approval_token, repoOverride: "nir-nmttg/private-svc", ghCli: gh }),
      /一致しません/
    );

    // Tamper title inside issue-plan.json without changing approval_token -> recompute catches it
    const planPath = path.join(tmp, "issue-plan.json");
    const tampered = JSON.parse(fs.readFileSync(planPath, "utf8"));
    tampered.items[0].title = "[critical] Hijacked";
    writeJsonAtomic(planPath, tampered);
    assert.throws(
      () => createIssues({ runDir: tmp, confirmToken: plan.approval_token, ghCli: gh }),
      /改変されています/
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issues: blocks secret patterns and rejects mismatched token or tampered markdown", () => {
  const tmp = makeTempDir("sao-iss-sec-");
  try {
    setupRunWithCategories(tmp, [
      { slug: "01-ok", title: "[high] OK", fingerprint: "fp-ok", body: "# Safe finding" },
      { slug: "02-sec", title: "[high] Secret", fingerprint: "fp-sec", body: "Leak ghp_1234567890abcdefghij1234567890" },
    ]);
    const ghState = path.join(tmp, "gh-state.json");
    const gh = makeFakeGh(tmp, ghState);
    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: true, isArchived: false },
      issues: [],
    });

    const plan = planIssues({ runDir: tmp, ghCli: gh });
    assert.equal(plan.counts.create, 1);
    assert.equal(plan.counts.blocked, 1);
    assert.equal(JSON.parse(fs.readFileSync(ghState, "utf8")).issues.length, 0);

    // Wrong token rejected
    assert.throws(() => createIssues({ runDir: tmp, confirmToken: "bad-token", ghCli: gh }), /承認トークンが一致しない/);

    // Tamper body after plan -> aborted_hash_changed
    fs.appendFileSync(path.join(tmp, "ja-report", "categories", "01-ok.md"), "\ntampered\n");
    const tamperedRes = createIssues({ runDir: tmp, confirmToken: plan.approval_token, ghCli: gh });
    assert.equal(tamperedRes.counts.created, 0);
    assert.equal(tamperedRes.results[0].status, "aborted_hash_changed");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issues: idempotent retry after midpoint failure creates only remaining issues", () => {
  const tmp = makeTempDir("sao-iss-idem-");
  try {
    setupRunWithCategories(tmp, [
      { slug: "01-a", title: "[high] A", fingerprint: "fp-a", body: "# A" },
      { slug: "02-b", title: "[medium] B", fingerprint: "fp-b", body: "# B" },
      { slug: "03-c", title: "[low] C", fingerprint: "fp-c", body: "# C" },
    ]);
    const ghState = path.join(tmp, "gh-state.json");
    const gh = makeFakeGh(tmp, ghState);
    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: true, isArchived: false },
      issues: [],
      failOnCall: 2,
    });

    const plan1 = planIssues({ runDir: tmp, ghCli: gh });
    assert.equal(plan1.counts.create, 3);
    const res1 = createIssues({ runDir: tmp, confirmToken: plan1.approval_token, ghCli: gh });
    assert.equal(res1.counts.created, 2); // 1st and 3rd succeeded, 2nd failed with 502 (UNKNOWN)
    assert.equal(res1.counts.unknown, 1);

    // Clear simulated failure and re-plan + create
    const st = JSON.parse(fs.readFileSync(ghState, "utf8"));
    delete st.failOnCall;
    writeJsonAtomic(ghState, st);

    const plan2 = planIssues({ runDir: tmp, ghCli: gh });
    assert.equal(plan2.counts.create, 1);
    assert.equal(plan2.counts.skip_existing, 2);
    const res2 = createIssues({ runDir: tmp, confirmToken: plan2.approval_token, ghCli: gh });
    assert.equal(res2.counts.created, 1);
    assert.equal(JSON.parse(fs.readFileSync(ghState, "utf8")).issues.length, 3);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issues: rejects repo rename/transfer mismatch and active issues.lock, and recovers from stale lock", () => {
  const tmp = makeTempDir("sao-iss-lock-");
  try {
    setupRunWithCategories(tmp, [{ slug: "01-a", title: "[high] A", fingerprint: "fp-a", body: "# A" }]);
    const ghState = path.join(tmp, "gh-state.json");
    const gh = makeFakeGh(tmp, ghState);
    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "nir-nmttg/private-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: true, isArchived: false },
      issues: [],
    });

    const plan = planIssues({ runDir: tmp, ghCli: gh });

    // Active lock with current live PID blocks concurrent createIssues
    const lockPath = path.join(tmp, "issues.lock");
    writeJsonAtomic(lockPath, { pid: process.pid });
    assert.throws(
      () => createIssues({ runDir: tmp, confirmToken: plan.approval_token, ghCli: gh }),
      /既に PID .* で実行中です/
    );

    // Stale lock (dead PID) is automatically cleaned up, and repo transfer mismatch is rejected
    writeJsonAtomic(lockPath, { pid: 999999 });
    writeJsonAtomic(ghState, {
      repoView: { nameWithOwner: "other-org/moved-svc", visibility: "PRIVATE", isPrivate: true, hasIssuesEnabled: true, isArchived: false },
      issues: [],
    });
    assert.throws(
      () => createIssues({ runDir: tmp, confirmToken: plan.approval_token, ghCli: gh }),
      /改名・移転されています/
    );
    assert.equal(fs.existsSync(lockPath), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
