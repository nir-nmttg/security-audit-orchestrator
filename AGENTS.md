# AGENTS.md

`security-audit-orchestrator` リポジトリの保守・開発ルールを定義する。

## 設計原則と不変条件

1. **決定論コアとローカル LLM の分離**
   - リトライ制御、状態管理、原本 JSON 照合、GitHub Issue 安全ゲートはすべて `lib/*.cjs`（Node.js 標準ライブラリのみ、外部 npm 依存ゼロ）に置く。
   - OpenCode コマンド・エージェント定義（`opencode/`）は対話・`sao` CLI 呼び出し・結果説明に専念する。
2. **upstream（Cloudflare `security-audit-skill`）の無改造・最新追従**
   - `config/upstream.json` でリポジトリと追従ブランチ（`main`）を定義し、`scripts/sync-upstream.sh`（および `sao sync-upstream`）によって `~/.local/share/security-audit-orchestrator/vendor/security-audit-skill` へ常に最新版を無改造配置する（直接編集・フォークしない）。
   - upstream のコミットが変わった場合は `self-test` キャッシュを自動失効させ、実行中の `run.lock` がある間の切替と途中再開時の版混在を拒否する。
   - 旧 `~/.agents/skills/security-audit/` を上書き・削除しない。
3. **他社モデルフォールバックの安全契約**
   - 停止パケットは**無加工のまま**次モデルへ渡す（言い換えや回避加工を行わない）。
   - 最大リトライ回数は別モデルで 2 回（計最大 3 モデル）。
   - `--self-test` 失敗・認証不備・引数エラー等の致命的障害では次モデルへ進まず即停止する。
   - 全モデル停止パケットは `exhausted.json` と `90-未調査ユニット.md` へ明示分離し、「問題なし」と混同させない。
4. **OpenCode 配置の分離**
   - リンク先は `~/.config/opencode/{commands,agents}/` と `~/.local/bin/sao` のみとする。
   - `~/.agents/skills/` および `~/.claude/skills/` へはリンクしない（サブエージェント再帰読み込み防止）。
5. **GitHub Issue 作成の安全ゲート**
   - `PRIVATE` 以外の公開範囲、アーカイブ済み、Issue 無効のリポジトリは拒否する。
   - 秘密情報パターンを含む Markdown、承認後に改変された Markdown は作成をブロックする。
   - `plan`（dry-run）→ 確認トークン付き `create` の 2 段階と、隠しマーカーによる重複防止を維持する。

## 変更時の確認

- 変更後は必ず以下を実行して全通過を確認する。
  - `npm test`（`node --test tests/*.test.cjs`）
  - `for s in scripts/*.sh; do bash -n "$s" || exit 1; done`
  - `git diff --check`
- テスト用フィクスチャに自社サービスのコード・実脆弱性情報・秘密情報を含めないこと。
