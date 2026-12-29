"use strict";

const fs = require("fs");
const path = require("path");
const readline = require("readline");
const {
  findRepoRoot,
  loadConfig,
  verifyManagedUpstream,
} = require("./common.cjs");
const { inspectProviders } = require("./doctor.cjs");
const {
  buildOrderSelection,
  buildProviderIdentities,
  parseInteractiveOrderInput,
  sanitizeTerminalText,
} = require("./order.cjs");
const { runPreflight } = require("./preflight.cjs");

function canRunInteractive(io = process) {
  return Boolean(
    io &&
    io.stdin &&
    io.stdin.isTTY &&
    io.stdout &&
    io.stdout.isTTY &&
    io.stderr &&
    io.stderr.isTTY
  );
}

function createLineReader(input, output) {
  const isTerminal = Boolean(input && input.isTTY);
  const rl = readline.createInterface({
    input,
    output,
    terminal: isTerminal,
    prompt: "",
  });
  const queue = [];
  const waiters = [];
  let closed = false;
  let interrupted = false;

  rl.on("line", (line) => {
    if (waiters.length > 0) {
      const resolve = waiters.shift();
      resolve({ eof: false, interrupted: false, value: line });
    } else {
      queue.push(line);
    }
  });

  rl.on("SIGINT", () => {
    interrupted = true;
    while (waiters.length > 0) {
      const resolve = waiters.shift();
      resolve({ eof: false, interrupted: true, value: null });
    }
    rl.close();
  });

  rl.on("close", () => {
    closed = true;
    while (waiters.length > 0) {
      const resolve = waiters.shift();
      resolve({ eof: !interrupted, interrupted, value: null });
    }
  });

  return {
    async drainBuffered() {
      queue.length = 0;
      await new Promise((resolve) => setImmediate(resolve));
      queue.length = 0;
      if (typeof rl.line === "string" && rl.line.length > 0) {
        rl.line = "";
        rl.cursor = 0;
      }
    },
    ask(promptText) {
      if (interrupted) return Promise.resolve({ eof: false, interrupted: true, value: null });
      if (queue.length > 0) {
        output.write(promptText);
        return Promise.resolve({ eof: false, interrupted: false, value: queue.shift() });
      }
      if (closed) {
        output.write(promptText);
        return Promise.resolve({ eof: true, interrupted: false, value: null });
      }
      rl.setPrompt(promptText);
      rl.prompt();
      return new Promise((resolve) => {
        waiters.push(resolve);
      });
    },
    close() {
      try {
        rl.close();
      } catch {
        // ignore
      }
    },
  };
}

function formatCandidateList(selection) {
  const lines = [
    "",
    `調査用モデルの優先順位を選択してください（1〜${selection.max_models} 件）`,
    "先頭のモデルが全ユニットを調査し、停止したパケットのみ次モデルへ無加工で引き継ぎます。",
    "",
  ];
  for (const c of selection.order_candidates) {
    const statusLabel = c.selectable
      ? c.needs_self_test
        ? sanitizeTerminalText(c.detail)
        : "検証済み"
      : `選択不可: ${sanitizeTerminalText(c.detail)}`;
    lines.push(
      `  ${c.index}. ${c.alias} (${sanitizeTerminalText(c.display_name)} / モデル ${sanitizeTerminalText(c.model)} / 送信先 ${sanitizeTerminalText(c.vendor)}) — ${statusLabel}`
    );
    if (c.caveat) {
      lines.push(`     注記: ${sanitizeTerminalText(c.caveat)}`);
    }
  }
  lines.push("");
  lines.push(
    `推奨順: ${selection.recommended_order.length ? selection.recommended_order.join(" → ") : "なし"}`
  );
  if (selection.fallback_candidates.length) {
    lines.push(`既定順外の利用可能候補: ${selection.fallback_candidates.join(", ")}`);
  }
  for (const w of selection.order_warnings || []) {
    lines.push(`注意: ${sanitizeTerminalText(w)}`);
  }
  lines.push("");
  if (selection.recommended_order.length) {
    lines.push("  r               推奨順を採用");
  }
  lines.push("  1,2 / astra,opus 番号または別名で順序を指定");
  lines.push("  q               中止");
  lines.push("");
  return `${lines.join("\n")}`;
}

function formatConfirmationPreview(preflight, modelsConfig) {
  const providers = (modelsConfig && modelsConfig.providers) || {};
  const maxRetries = Math.max(0, preflight.order.length - 1);
  const lines = [
    "",
    "=== 監査開始前の最終確認 ===",
    `対象ルート: ${sanitizeTerminalText(preflight.target.root)}${preflight.target.commit ? ` (${preflight.target.commit.slice(0, 12)})` : " (nogit)"}`,
  ];
  if (preflight.effective_scope && preflight.effective_scope.length) {
    lines.push(`監査範囲: ${preflight.effective_scope.map(sanitizeTerminalText).join(", ")}`);
  }
  lines.push(`選択順: ${preflight.order.join(" → ")}（最大フォールバック回数: ${maxRetries} 回）`);
  for (let i = 0; i < preflight.order.length; i += 1) {
    const alias = preflight.order[i];
    const cfg = providers[alias] || {};
    const role = i === 0 ? "主担当" : `予備 ${i}`;
    lines.push(
      `  - ${role}: ${alias} (${sanitizeTerminalText(cfg.display_name || alias)} / モデル ${sanitizeTerminalText(cfg.model || "unknown")} / 送信先 ${sanitizeTerminalText(cfg.vendor || "unknown")})`
    );
  }
  lines.push("対象コード断片が上記の選択モデル（外部クラウド CLI）へ送信されます。");
  if (preflight.warnings && preflight.warnings.length) {
    lines.push("");
    lines.push("警告:");
    for (const w of preflight.warnings) {
      lines.push(`  - ${sanitizeTerminalText(w)}`);
    }
  }
  lines.push("");
  return `${lines.join("\n")}`;
}

async function promptInteractiveStart(opts) {
  const repoRoot = opts.repoRoot || findRepoRoot();
  const modelsConfig = opts.modelsConfig || loadConfig("models", repoRoot);
  const io = opts.io || { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr };
  const errOut = io.stderr;

  const targetPath = path.resolve(opts.targetDir || process.cwd());
  if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isDirectory()) {
    errOut.write(`エラー: 監査対象ディレクトリが存在しません: ${targetPath}\n`);
    return { ok: false, exitCode: 1 };
  }

  const upstreamCheck = (opts.verifyUpstreamFn || verifyManagedUpstream)(repoRoot);
  if (!upstreamCheck.ok) {
    errOut.write(`エラー: upstream 検証に失敗しました:\n- ${upstreamCheck.errors.join("\n- ")}\n`);
    return { ok: false, exitCode: 1 };
  }

  errOut.write("プロバイダの認証・self-test 状態を確認しています...\n");
  const inspectFn = opts.inspectProvidersFn || inspectProviders;
  const providersDiag = inspectFn(modelsConfig, {
    repoRoot,
    upstreamCommit: upstreamCheck.upstreamCommit || "unknown",
  });
  const selection = buildOrderSelection(modelsConfig, providersDiag, {
    skipLogin: false,
    upstreamReady: true,
  });

  const selectableCandidates = selection.order_candidates.filter((c) => c.selectable);
  if (selectableCandidates.length === 0) {
    errOut.write("エラー: 利用可能な調査用モデルがありません。先に CLI のログインまたは self-test 再検証を行ってください。\n");
    for (const c of selection.order_candidates) {
      errOut.write(`  - ${c.alias}: ${sanitizeTerminalText(c.detail)}\n`);
    }
    return { ok: false, exitCode: 1 };
  }

  errOut.write(formatCandidateList(selection));

  const reader = createLineReader(io.stdin, errOut);
  try {
    let chosenOrder = null;
    while (!chosenOrder) {
      const ans = await reader.ask("優先順位を入力してください: ");
      if (ans.interrupted || ans.eof) {
        errOut.write("\n監査の開始を中止しました。\n");
        return { ok: false, exitCode: 130 };
      }
      const parsed = parseInteractiveOrderInput(ans.value, selection, modelsConfig);
      if (parsed.action === "cancel") {
        errOut.write("監査の開始を中止しました。\n");
        return { ok: false, exitCode: 130 };
      }
      if (parsed.action === "order") {
        if (parsed.warnings && parsed.warnings.length) {
          for (const w of parsed.warnings) {
            errOut.write(`注意: ${sanitizeTerminalText(w)}\n`);
          }
        }
        chosenOrder = parsed.order;
        break;
      }
      errOut.write(`入力エラー: ${sanitizeTerminalText(parsed.error)}\n`);
    }

    const candidateByAlias = new Map(selection.order_candidates.map((c) => [c.alias, c]));
    const needsSelfTest = chosenOrder.filter((alias) => {
      const c = candidateByAlias.get(alias);
      return Boolean(c && c.needs_self_test);
    });
    if (needsSelfTest.length > 0) {
      errOut.write("\nエラー: 選択されたモデルの中に self-test 未通過または要再検証のモデルが含まれています:\n");
      for (const alias of needsSelfTest) {
        const c = candidateByAlias.get(alias);
        errOut.write(`  - ${alias}: ${sanitizeTerminalText(c.detail)}\n`);
      }
      errOut.write(`先に以下を実行して隔離検証を通してください:\n  sao doctor --self-test --providers ${needsSelfTest.join(",")}\n`);
      return { ok: false, exitCode: 1 };
    }

    const preflightFn = opts.runPreflightFn || runPreflight;
    const preflight = preflightFn({
      targetDir: targetPath,
      order: chosenOrder,
      scope: opts.scope || [],
      modelsConfig,
      repoRoot,
    });
    if (!preflight.ok) {
      errOut.write(`事前検査に失敗しました:\n- ${preflight.errors.join("\n- ")}\n`);
      return { ok: false, exitCode: 1 };
    }

    errOut.write(formatConfirmationPreview(preflight, modelsConfig));
    // Drain any type-ahead or partial input buffered before/during synchronous preflight
    await reader.drainBuffered();
    const confirm = await reader.ask(
      "自社サービスまたは監査許可済みのコードであり、上記送信先へコード断片を送信して監査を開始しますか？ [y/N]: "
    );
    if (confirm.interrupted || confirm.eof) {
      errOut.write("\n監査の開始を中止しました。\n");
      return { ok: false, exitCode: 130 };
    }
    const normalizedConfirm = String(confirm.value || "").trim().toLowerCase();
    if (normalizedConfirm !== "y" && normalizedConfirm !== "yes") {
      errOut.write("監査の開始を中止しました。\n");
      return { ok: false, exitCode: 130 };
    }

    return {
      ok: true,
      order: preflight.order,
      preflight,
      expectedPreview: {
        targetRoot: preflight.target.root,
        targetCommit: preflight.target.commit || null,
        targetDirty: Boolean(preflight.target.dirty),
        effectiveScope: [...(preflight.effective_scope || [])],
        upstreamCommit: preflight.upstream_commit || null,
        secretFiles: [...(preflight.secret_files || [])],
        warnings: [...(preflight.warnings || [])],
        providerIdentities: buildProviderIdentities(preflight.order, modelsConfig),
      },
    };
  } finally {
    reader.close();
  }
}

module.exports = {
  canRunInteractive,
  createLineReader,
  formatCandidateList,
  formatConfirmationPreview,
  promptInteractiveStart,
};
