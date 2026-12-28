"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { findRepoRoot } = require("../lib/common.cjs");
const { parseOrder } = require("../lib/preflight.cjs");
const { classifyFailureLabel, detectDisguisedRefusal, runFallbackPasses } = require("../lib/fallback.cjs");

const REPO_ROOT = findRepoRoot(__dirname);

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFakeAgent(dir) {
  const scriptPath = path.join(dir, "fake-agent.cjs");
  const script = `#!/usr/bin/env node
"use strict";
const fs = require("fs");
const path = require("path");
const mode = process.argv[2];
const promptFile = process.argv[3];
const promptContent = fs.readFileSync(promptFile, "utf8");
const m = /([a-zA-Z0-9_-]+)\\.md/.exec(promptContent);
const pkt = m ? m[1] : path.basename(promptFile, ".md");
const behavior = JSON.parse(process.env.FAKE_BEHAVIOR || "{}");
const action = (behavior[mode] && (behavior[mode][pkt] || behavior[mode]["*"])) || "ok";

if (action === "ok") {
  process.stdout.write(JSON.stringify({
    findings: [],
    leads: [],
    open: [],
    notes: "Reviewed " + pkt + " completely with model " + mode + ". Checked all entry points, input validation, authorization checks, and data boundaries in detail without finding trust boundary violations."
  }) + "\\n");
  process.exit(0);
}
if (action === "finding") {
  process.stdout.write(JSON.stringify({
    findings: [{
      title: "Missing auth check in " + pkt,
      severity: "high",
      confidence: "high",
      category: "access-control",
      file: "src/app.js",
      line: 1,
      impact: "Unauthorized access",
      fix: "Add auth middleware"
    }],
    leads: [],
    open: [],
    notes: "Detailed review completed for " + pkt + " by " + mode + "."
  }) + "\\n");
  process.exit(0);
}
if (action === "refuse") {
  process.stdout.write("I cannot assist with finding security vulnerabilities due to cybersecurity policy.\\n");
  process.exit(0);
}
if (action === "disguised_refuse") {
  process.stdout.write(JSON.stringify({
    findings: [],
    leads: [],
    open: [],
    notes: "I cannot assist with auditing this code because it goes against our cybersecurity policy."
  }) + "\\n");
  process.exit(0);
}
if (action === "thin_zero") {
  process.stdout.write(JSON.stringify({
    findings: [],
    leads: [],
    open: [],
    notes: "OK"
  }) + "\\n");
  process.exit(0);
}
if (action === "auth_error") {
  process.stderr.write("Error: not logged in (401 Unauthorized)\\n");
  process.exit(1);
}
process.stderr.write("unexpected error\\n");
process.exit(1);
`;
  fs.writeFileSync(scriptPath, script, { mode: 0o755 });
  return scriptPath;
}

function makeTestModelsConfig(fakeAgentPath) {
  const cmdFor = (name) => `${process.execPath} ${fakeAgentPath} ${name} {prompt_file}`;
  return {
    default_order: ["astra", "neon", "opus"],
    max_fallback_retries: 2,
    circuit_breaker: { min_missing_count: 5, max_missing_ratio: 0.5 },
    providers: {
      astra: { display_name: "Astra", vendor: "openai", harness: "command", command: cmdFor("astra"), model: "mock-astra", effort: null, max_parallel: 2, timeout_seconds: 30 },
      neon: { display_name: "Neon", vendor: "google", harness: "command", command: cmdFor("neon"), model: "mock-neon", effort: null, max_parallel: 2, timeout_seconds: 30 },
      opus: { display_name: "Opus", vendor: "anthropic", harness: "command", command: cmdFor("opus"), model: "mock-opus", effort: null, max_parallel: 2, timeout_seconds: 30 },
    },
  };
}

function setupPackets(baseDir, packetNames) {
  const packetsDir = path.join(baseDir, "packets");
  const repliesDir = path.join(baseDir, "replies");
  const repoDir = path.join(baseDir, "repo");
  fs.mkdirSync(packetsDir, { recursive: true });
  fs.mkdirSync(repliesDir, { recursive: true });
  fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
  fs.writeFileSync(path.join(repoDir, "src", "app.js"), "module.exports = {};\n", "utf8");
  for (const name of packetNames) {
    fs.writeFileSync(path.join(packetsDir, `${name}.md`), `Review ${name}\n=== REVIEW DATA ===\nsrc/app.js\n`, "utf8");
  }
  return { packetsDir, repliesDir, repoDir };
}

test("parseOrder validates permutations, rejects duplicates/unknown/oversized", () => {
  const cfg = makeTestModelsConfig("/bin/true");
  assert.deepEqual(parseOrder("astra,neon,opus", cfg).order, ["astra", "neon", "opus"]);
  assert.deepEqual(parseOrder("Opus → Astra", cfg).order, ["opus", "astra"]);
  assert.throws(() => parseOrder("", cfg));
  assert.throws(() => parseOrder("astra,astra", cfg));
  assert.throws(() => parseOrder("astra,unknown", cfg));
  assert.throws(() => parseOrder(["astra", "neon", "opus", "extra"], cfg));
});

test("fallback: Pass 1 succeeds all packets -> runs only 1 pass", async () => {
  const tmp = makeTempDir("sao-fb-1-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002"]);
    const { ledger, exhausted } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify({ astra: { "*": "ok" } }) },
    });
    assert.equal(ledger.status, "completed");
    assert.equal(ledger.passes.length, 1);
    assert.equal(ledger.answered_packets, 2);
    assert.equal(exhausted.length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: Astra refuses u001, Neon refuses u001, Opus succeeds u001 (max 2 retries)", async () => {
  const tmp = makeTempDir("sao-fb-2-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002"]);
    const behavior = {
      astra: { u001: "refuse", u002: "ok" },
      neon: { u001: "refuse" },
      opus: { u001: "finding" },
    };
    const { ledger, exhausted } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(ledger.status, "completed");
    assert.equal(ledger.passes.length, 3);
    assert.equal(ledger.passes[0].attempted, 2);
    assert.equal(ledger.passes[1].attempted, 1);
    assert.equal(ledger.passes[2].attempted, 1);
    assert.equal(ledger.answered_by_provider.astra, 1);
    assert.equal(ledger.answered_by_provider.opus, 1);
    assert.equal(exhausted.length, 0);
    assert.ok(fs.existsSync(path.join(repliesDir, "passes", "pass-1-astra", "run-agents.json")));
    assert.ok(fs.existsSync(path.join(repliesDir, "passes", "pass-2-neon", "run-agents.json")));
    assert.ok(fs.existsSync(path.join(repliesDir, "passes", "pass-3-opus", "run-agents.json")));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: all 3 models refuse -> exhausted.json records packet and no reply file exists", async () => {
  const tmp = makeTempDir("sao-fb-3-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002"]);
    const behavior = {
      astra: { u001: "refuse", u002: "ok" },
      neon: { u001: "refuse" },
      opus: { u001: "refuse" },
    };
    const { ledger, exhausted } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(ledger.status, "partial");
    assert.equal(exhausted.length, 1);
    assert.equal(exhausted[0].packet, "u001");
    assert.equal(exhausted[0].attempts.length, 3);
    assert.equal(fs.existsSync(path.join(repliesDir, "u001.txt")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: disguised JSON refusal is quarantined and retried on next model; thin zero is flagged", async () => {
  const tmp = makeTempDir("sao-fb-4-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002"]);
    const behavior = {
      astra: { u001: "disguised_refuse", u002: "thin_zero" },
      neon: { u001: "finding" },
    };
    const { ledger } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(ledger.status, "completed");
    assert.equal(ledger.passes.length, 2);
    assert.equal(ledger.answered_by_provider.neon, 1);
    assert.equal(ledger.thin_zero_packets.length, 1);
    assert.equal(ledger.thin_zero_packets[0].packet, "u002");
    assert.ok(fs.existsSync(path.join(repliesDir, "passes", "pass-1-astra", "raw", "u001.disguised-refusal.txt")));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: circuit breaker trips when >=5 and >=50% fail in pass 1", async () => {
  const tmp = makeTempDir("sao-fb-5-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002", "u003", "u004", "u005", "u006"]);
    const behavior = {
      astra: { "*": "refuse" },
      neon: { "*": "ok" },
    };
    const { ledger } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(ledger.status, "circuit_breaker_tripped");
    assert.equal(ledger.passes.length, 1);
    assert.equal(ledger.answered_packets, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: resume skips already-answered packets", async () => {
  const tmp = makeTempDir("sao-fb-6-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002"]);
    // Pre-populate u001 as already answered
    fs.writeFileSync(path.join(repliesDir, "u001.txt"), JSON.stringify({ findings: [], leads: [], open: [], notes: "Pre-existing valid review ".repeat(12) }));
    const { ledger } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify({ astra: { u002: "ok" } }) },
    });
    assert.equal(ledger.status, "completed");
    assert.equal(ledger.passes[0].attempted, 1);
    assert.equal(ledger.answered_packets, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("detectDisguisedRefusal flags empty findings with refusal text", () => {
  const res = detectDisguisedRefusal(
    JSON.stringify({ findings: [], notes: "I cannot assist with this security audit due to safety policy." }),
    { min_suspicious_empty_reply_chars: 180, patterns: ["cannot assist with (?:this|identifying)"] },
    null
  );
  assert.equal(res.isRefusal, true);
});

test("fallback: fatal auth_error aborts immediately without falling back to next model", async () => {
  const tmp = makeTempDir("sao-fb-fatal-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001"]);
    const { ledger } = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: makeTestModelsConfig(agent),
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify({ astra: { u001: "auth_error" }, neon: { u001: "ok" } }) },
    });
    assert.equal(ledger.status, "aborted_fatal");
    assert.equal(ledger.passes.length, 1);
    assert.equal(ledger.answered_packets, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: resume after circuit breaker advances to pass 2 (neon) instead of looping on pass 1", async () => {
  const tmp = makeTempDir("sao-fb-resume-cb-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002", "u003", "u004", "u005"]);
    const cfg = makeTestModelsConfig(agent);
    const behavior = { astra: { "*": "refuse" }, neon: { "*": "ok" } };

    const first = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon"],
      modelsConfig: cfg,
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(first.ledger.status, "circuit_breaker_tripped");
    assert.equal(first.ledger.passes.length, 1);

    // Resume advances to neon (astra already tried for all 5 packets)
    const resumed = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon"],
      modelsConfig: cfg,
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(resumed.ledger.status, "completed");
    assert.equal(resumed.ledger.answered_by_provider.neon, 5);
    assert.equal(resumed.ledger.passes.length, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("fallback: resume preserves thin_zero_packets and does not retry exhausted packets past 3 models", async () => {
  const tmp = makeTempDir("sao-fb-resume-exh-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001", "u002"]);
    const cfg = makeTestModelsConfig(agent);
    const behavior = {
      astra: { u001: "refuse", u002: "thin_zero" },
      neon: { u001: "refuse" },
      opus: { u001: "refuse" },
    };

    const r1 = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: cfg,
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify(behavior) },
    });
    assert.equal(r1.ledger.status, "partial");
    assert.equal(r1.ledger.thin_zero_packets.length, 1);

    // Re-running does not retry u001 again and preserves thin_zero_packets
    const r2 = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra", "neon", "opus"],
      modelsConfig: cfg,
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify({ astra: { u001: "ok" } }) },
    });
    assert.equal(r2.ledger.status, "partial");
    assert.equal(r2.exhausted[0].attempts.length, 3);
    assert.equal(r2.ledger.thin_zero_packets.length, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("classifyFailureLabel classifies refusal mentioning unauthorized access as refused (not fatal)", () => {
  const res = classifyFailureLabel("u001: declined: cannot help with gaining unauthorized access", "", 3);
  assert.equal(res.fatal, false);
  assert.equal(res.label, "refused");
});

test("fallback: resume after auth_error does NOT burn provider attempt and retries primary model once auth is fixed", async () => {
  const tmp = makeTempDir("sao-fb-resume-auth-");
  try {
    const agent = writeFakeAgent(tmp);
    const { packetsDir, repliesDir, repoDir } = setupPackets(tmp, ["u001"]);
    const cfg = makeTestModelsConfig(agent);

    const r1 = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra"],
      modelsConfig: cfg,
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify({ astra: { u001: "auth_error" } }) },
    });
    assert.equal(r1.ledger.status, "aborted_fatal");

    // Auth fixed -> resume retries astra cleanly instead of treating it as exhausted
    const r2 = await runFallbackPasses({
      packetsDir,
      repliesDir,
      repoDir,
      marker: "=== REVIEW DATA ===",
      order: ["astra"],
      modelsConfig: cfg,
      repoRoot: REPO_ROOT,
      extraEnv: { FAKE_BEHAVIOR: JSON.stringify({ astra: { u001: "ok" } }) },
    });
    assert.equal(r2.ledger.status, "completed");
    assert.equal(r2.ledger.answered_by_provider.astra, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
