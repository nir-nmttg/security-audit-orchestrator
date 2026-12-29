"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");
const {
  extractFirstJsonObject,
  ollamaTranslateFinding,
  sanitizeTranslatedFields,
  sourceHashForFinding,
} = require("../lib/translate.cjs");

test("translate: extractFirstJsonObject handles raw, fenced, prose-wrapped, and invalid JSON", () => {
  assert.deepEqual(extractFirstJsonObject('{"title":"ok"}'), { title: "ok" });
  assert.deepEqual(extractFirstJsonObject('```json\n{"title":"fenced"}\n```'), { title: "fenced" });
  assert.deepEqual(extractFirstJsonObject('Here is the result:\n{"title":"wrapped"}\nDone.'), { title: "wrapped" });
  assert.equal(extractFirstJsonObject("[1, 2, 3]"), null);
  assert.equal(extractFirstJsonObject("not json at all"), null);
});

test("translate: sanitizeTranslatedFields prevents hallucination on empty fields and normalizes title newlines", () => {
  const sourceFields = {
    title: "Original title",
    attacker: "Unauthenticated user",
    path: "",
    missing_control: "Missing authz",
    impact: "Data read",
    fix: "",
    holds_if: "",
  };
  const out = sanitizeTranslatedFields(
    {
      title: "翻訳済み\nタイトル\r\nです",
      attacker: "",
      path: "hallucinated path",
      missing_control: "認可欠如",
      impact: 12345,
      fix: "hallucinated fix",
      holds_if: "hallucinated condition",
    },
    sourceFields
  );
  assert.equal(out.title, "翻訳済み タイトル です");
  assert.equal(out.attacker, "Unauthenticated user");
  assert.equal(out.path, "");
  assert.equal(out.missing_control, "認可欠如");
  assert.equal(out.impact, "Data read");
  assert.equal(out.fix, "");
  assert.equal(out.holds_if, "");
});

test("translate: sourceHashForFinding tracks only the 7 translatable source fields", () => {
  const base = {
    id: "F-1",
    severity: "high",
    file: "src/a.js",
    line: 10,
    title: "Issue A",
    attacker: "Remote",
    path: "/api",
    missing_control: "Auth",
    impact: "Leak",
    fix: "Check auth",
    holds_if: "",
  };
  const sameContent = { ...base, id: "F-2", severity: "low", line: 99 };
  const changedImpact = { ...base, impact: "Account takeover" };
  assert.equal(sourceHashForFinding(base), sourceHashForFinding(sameContent));
  assert.notEqual(sourceHashForFinding(base), sourceHashForFinding(changedImpact));
});

test("translate: ollamaTranslateFinding handles success, HTTP errors, and invalid payload", async () => {
  let mode = "ok";
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (mode === "ok") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            message: {
              content: JSON.stringify({
                title: "認証バイパス\nの恐れ",
                attacker: "未認証ユーザー",
                path: "",
                missing_control: "",
                impact: "不正アクセス",
                fix: "検証を追加",
                holds_if: "余分な推測",
              }),
            },
          })
        );
        return;
      }
      if (mode === "http500") {
        res.writeHead(500, { "Content-Type": "text/plain" });
        res.end("server error");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ message: { content: '{"title":"   "}' } }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const finding = {
      title: "Auth bypass",
      attacker: "Unauthenticated user",
      impact: "Unauthorized access",
      fix: "Add verification",
    };
    const translated = await ollamaTranslateFinding(finding, { ollamaBaseUrl: baseUrl, model: "test-model", timeoutSeconds: 5 });
    assert.equal(translated.title, "認証バイパス の恐れ");
    assert.equal(translated.holds_if, "");

    mode = "http500";
    await assert.rejects(
      () => ollamaTranslateFinding(finding, { ollamaBaseUrl: baseUrl, model: "test-model", timeoutSeconds: 5 }),
      /HTTP 500/
    );

    mode = "empty_title";
    await assert.rejects(
      () => ollamaTranslateFinding(finding, { ollamaBaseUrl: baseUrl, model: "test-model", timeoutSeconds: 5 }),
      /有効な JSON を取得できませんでした/
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
