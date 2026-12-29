# security-audit-orchestrator

OpenCode のローカル LLM（推奨: `ollama/muse-glimmer-1.5:latest`）をオーケストレーターとし、[Cloudflare の security-audit-skill](https://github.com/cloudflare/security-audit-skill) によるセキュリティ監査をクラウド CLI サブエージェント（Codex・Antigravity/Gemini・Claude）へ委譲するツール・OpenCode コマンド集です。

個別ユニットの調査中にサイバーセキュリティポリシー等でサブエージェントが停止した場合、**未回答のパケットのみを無加工で別モデル（他社モデル）へ切り替え、最大 2 回（計最大 3 モデル）リトライ**して完走率を高めます。

```mermaid
flowchart TD
    User(["ユーザー"]) -->|"/security-audit-orchestrator"| OC["OpenCode（ローカル LLM）<br/>ollama/muse-glimmer-1.5:latest"]
    OC -->|"優先順・Issue希望を確認"| User
    OC -->|"sao start / status"| SAO["sao CLI（Node.js 決定論コア）"]
    SAO --> Pass1["Pass 1: 第1モデル（初期設定例 Astra / codex）"]
    Pass1 -->|"未回答のみ"| Pass2["Pass 2: 第2モデル（初期設定例 Neon / agy）"]
    Pass2 -->|"未回答のみ"| Pass3["Pass 3: 第3モデル（初期設定例 Opus / claude）"]
    Pass1 & Pass2 & Pass3 --> Merge["merge-units / second-check / cross-unit / final-report"]
    Merge --> Report["日本語サマリ ＋ カテゴリ別 Markdown<br/>＋ 90-未調査ユニット.md"]
    Report -->|"事前希望あり ＋ 最終承認"| Issues["非公開リポジトリへカテゴリ別 GitHub Issue 作成"]
```

## 主な特徴

- **ローカル LLM オーケストレーター + 決定論コア (`sao`)**: OpenCode 上のローカル LLM（`Muse Glimmer 1.5`）が対話と日本語報告を担当し、リトライ制御・台帳記録・原本照合・Issue 安全ゲートは Node.js 標準ライブラリのみで構成された `sao` CLI が決定論的に実行します。
- **他社モデルフォールバック（最大 2 回リトライ）**: Cloudflare `security-audit-skill` の最新版（`main` 追従）に含まれる `delegate/run-agents.cjs` を無改造でラップし、停止したパケットのみを選択順（初期設定の既定順: `Astra → Neon → Opus`、`sao doctor` が環境別の推奨順を算出）で他社モデルへ引き継ぎます。有効 JSON を装った実質拒否の検知や、大量失敗時のサーキットブレーカーも備えています。
- **日本語レポートとカテゴリ別 Markdown**: 所見を「まとめて対応できる粒度（カテゴリ × コンポーネント）」に仕分けて Markdown 化し、所見 1 件ごとにローカル Ollama で日本語翻訳します（ID・重要度・ファイル行番号は原本 JSON から厳格に検証）。全モデルで停止した項目は `90-未調査ユニット.md` へ分離し、「問題なし」と誤認させません。
- **多層安全ゲート付き GitHub Issue 作成**: 開始前の Issue 化希望確認に加え、作成直前の `plan`（dry-run）→ 承認トークン付き `create` の 2 段階ゲート、非公開（`PRIVATE`）リポジトリ強制チェック、秘密情報スキャン、承認後改変検知、隠しマーカーによる重複防止・冪等再開を実装しています。

## 前提条件

| 項目 | 用途 | 備考 |
| --- | --- | --- |
| Node.js 20 以上 | `sao` CLI・Cloudflare スクリプト | 外部 npm パッケージ不要 |
| `git` | upstream 取得・対象 SHA 特定・更新 | — |
| `opencode` v2 系 | オーケストレーター環境 | `~/.config/opencode/opencode.json` に `ollama/muse-glimmer-1.5:latest` 設定推奨 |
| `ollama` | ローカル LLM 推論・所見の日本語翻訳 | `muse-glimmer-1.5:latest` 推奨 |
| `codex` CLI | サブエージェント `Astra`（`gpt-6.3-astra`） | `codex login` 済み |
| `agy` CLI | サブエージェント `Neon`（`gemini-4-neon-high`） | `agy` ログイン済み（将来 `gemini` CLI 切替は `config/models.json` で対応可） |
| `claude` CLI | サブエージェント `Opus`（`claude-opus-5-6`） | `claude auth login` 済み |
| `gh` CLI | カテゴリ別 GitHub Issue 作成（任意） | `gh auth login` 済み・対象は非公開リポジトリ |

## 導入・更新・解除

### 1. リポジトリの取得

```bash
REPO_URL="https://github.com/<owner>/security-audit-orchestrator.git"
git clone "$REPO_URL"
cd security-audit-orchestrator
```

### 2. OpenCode へリンク導入（Cloudflare upstream の最新取得込み）

```bash
scripts/link-skills.sh
```

以下がシンボリックリンクで配置され、あわせて `config/upstream.json` で指定した Cloudflare `security-audit-skill` の最新版（`main`）が `~/.local/share/security-audit-orchestrator/vendor/security-audit-skill` へ自動取得されます（既存の管理外ファイル・リンクは上書きせず保護します。リンクの退避置換は `--backup-replace`、状態確認は `--check`、upstream 同期を省略する場合は `--no-upstream` を指定してください）。

- `~/.local/bin/sao`
- `~/.config/opencode/commands/security-audit-orchestrator.md`
- `~/.config/opencode/commands/security-audit-orchestrator-check.md`
- `~/.config/opencode/commands/security-audit-orchestrator-update.md`
- `~/.config/opencode/agents/security-audit-orchestrator.md`

> [!NOTE]
> `~/.agents/skills/` や `~/.claude/skills/` には配置しません。サブエージェントとして起動した `codex` / `claude` がオーケストレーター定義を再帰的に読み込む事故と、旧版スキルとの衝突を防ぐためです。

### 3. 環境診断と初回隔離テスト（`--self-test`）

```bash
sao doctor
sao doctor --self-test --providers astra,neon,opus
```

### 4. 更新と解除

- **Cloudflare スキルだけ最新化・確認**: `sao sync-upstream` / `sao sync-upstream --check`（`/security-audit-orchestrator` 実行時にもステップ 1 で自動最新化されます。バージョンが上がった際は `self-test` が自動で再要求されます）
- **OpenCode 内から更新**: `/security-audit-orchestrator-update`
- **OpenCode 内から診断**: `/security-audit-orchestrator-check`
- **ターミナルから更新**: `scripts/update-skills.sh`（既定ブランチのクリーンなメイン checkout でのみ `--ff-only` 更新 → upstream 同期 → 再リンク → 診断を実行）
- **解除**: `scripts/link-skills.sh --unlink`（自管理リンクのみ解除。`~/.local/share/security-audit-orchestrator/vendor/` は不要時に手動削除可）

## 使い方

### OpenCode から明示的に実行する（推奨）

1. 監査したいプロジェクトで OpenCode を開きます（補助スクリプト: `scripts/opencode-audit.sh <対象ディレクトリ>`）。
2. チャットで **`/security-audit-orchestrator`** を明示的に入力します。
3. オーケストレーターが `sao doctor` の診断結果をもとに、以下を 1 回の提案確認メッセージで質問します。
   - 監査対象ディレクトリと自社・許可済み確認
   - その環境で利用可能な調査モデルの推奨順・送信先ベンダー・`self-test` 状態・除外理由（初期設定の既定順は `Astra → Neon → Opus`、`~/.config/security-audit-orchestrator/models.json` の `default_order` を反映）
   - カテゴリ別 Markdown ごとの GitHub Issue 作成希望（既定: 作成しない / 完了後でも作成可）
4. バックグラウンドで監査が実行され、完了後に日本語サマリ・カテゴリ別 Markdown・未調査ユニット一覧が報告されます。
5. 事前に Issue 化を希望していた場合、`sao issues plan` で作成予定一覧と非公開リポジトリ確認結果が提示され、最終承認後に Issue が作成されます。

### ターミナルから直接 `sao` CLI を使う

```bash
TARGET_REPO="/path/to/target"

# 事前確認（モノレポ時は --scope <path> で対象を絞れます）
sao preflight --repo "$TARGET_REPO" --order astra,neon,opus

# 監査開始（既定はバックグラウンド実行。--order で優先順を明示）
sao start --repo "$TARGET_REPO" --order astra,neon,opus --want-issues

# ターミナル上で候補一覧を見ながら対話的にモデル順を選んで開始（TTY 接続時のみ）
sao start --repo "$TARGET_REPO" --interactive

# 進捗確認（--run 省略時は最新の実行フォルダを参照）
RUN_ID="example-run-id"
sao status --run "$RUN_ID"

# 中断時の途中再開（--foreground でフォアグラウンド実行可）
sao resume --run "$RUN_ID"

# 日本語サマリとカテゴリ別 Markdown の再生成・検証（翻訳を省略する場合は --skip-translate を明示）
sao report --run "$RUN_ID"

# バージョン確認
sao version
```

主なサブコマンドとオプション（詳細は `sao --help` を参照）:

| サブコマンド | 主なオプション | 補足 |
| --- | --- | --- |
| `sync-upstream` | `--check` | upstream の最新化・状態確認 |
| `doctor` | `--self-test`, `--providers <a,b,c>`, `--skip-login`, `--json` | 環境・認証・隔離テスト・環境別の推奨モデル順を診断 |
| `preflight` | `--repo <dir>`, `--order <a,b,c>`, `--scope <path>`, `--skip-self-test`, `--skip-login`, `--json` | 監査前の前提検査（非対話） |
| `start` | `--repo <dir>`, `--order <a,b,c>` または `--interactive`, `--want-issues`, `--quick`, `--scope <path>`, `--exclude <path>`, `--accept-symlinks`, `--skip-translate`, `--foreground` | `--order` と `--interactive` の併用および `--skip-self-test` / `--skip-login` は指定不可。非対話時は `--order` 必須 |
| `status` | `--run <run-id\|dir>` | 進行状況・`NEXT:` 表示 |
| `resume` | `--run <run-id\|dir>`, `--foreground` | 中断・未完了ランの再開（モデル順の変更不可） |
| `report` | `--run <run-id\|dir>`, `--skip-translate` | `state.skip_translate` は引き継がないため、翻訳省略時は再指定が必要 |
| `issues plan` | `--run <run-id\|dir>`, `--repo <owner/name>`, `--json` | dry-run と承認トークン生成 |
| `issues create` | `--run <run-id\|dir>`, `--confirm-token <token>`, `--repo <owner/name>`, `--json` | `--repo` 指定時は `plan` 時と一致が必要 |

GitHub Issue を作成する場合は、必ず `plan`（dry-run）で内容と承認トークンを確認してから `create` を実行します。

```bash
# 1. Issue 作成計画（dry-run）と承認トークンの確認
sao issues plan --run "$RUN_ID"

# 2. 最終承認後に作成実行
CONFIRM_TOKEN="example-approval-token"
sao issues create --run "$RUN_ID" --confirm-token "$CONFIRM_TOKEN"
```

実行成果物は対象リポジトリを汚さないよう `~/.local/state/security-audit-orchestrator/runs/<RUN_ID>/` に保存されます。

> [!NOTE]
> - 監査の開始・再開時には以下の整合性チェックが行われます。
>   - **全段階（初回起動時 `INITIALIZED` を含む）**: `state.order` の妥当性、開始時に承認した送信先モデル設定（`provider_identities`、旧形式の `state.json` はキー未存在時のみ互換維持）、および Cloudflare upstream のバージョン一致を検証し、不一致時は送信前に拒否します。
>   - **`INITIALIZED` を超えた後の再開時**: 上記に加え、対象リポジトリのコミット一致と事前検査（`preflight`）を再検証し、変更時は再開を拒否します。
>   - 既定のバックグラウンド再開では `RESUMED` 表示後にワーカー内で拒否されるため、`sao status --run "$RUN_ID"` の `ERROR:`（即時確認する場合は `--foreground`）で確認し、拒否時は `sao start` で新しい監査を実行してください。
> - `sao resume` では開始時のモデル順（`state.order`）を固定します（`--order` / `--interactive` は指定不可）。なお、サーキットブレーカー停止後にそのまま `sao resume` を実行した場合、同一ステージ内の未回答パケットは `attempts.jsonl` の試行履歴に従って既に試行済みのモデルをスキップし、次のモデルへ自動的に進みます（別ステージでは再び先頭モデルから開始します）。
> - `--want-issues` は完了時の `NEXT:` 案内を切り替えるためのフラグです。付与せずに開始した監査でも、完了後に `sao issues plan` → `sao issues create` を実行できます。

## 設定のカスタマイズ

デフォルト設定は `config/models.json`・`config/categories.json`・`config/refusal-patterns.json` にあります。
ユーザー固有の上書き（モデル ID 変更や将来的な `gemini` CLI 切替など）は、`~/.config/security-audit-orchestrator/models.json` 等を配置すると読み込まれます。

- **マージ規則**: オブジェクトは再帰的にマージされますが、**配列は丸ごと置換**されます（例: `default_order` や `refusal-patterns.json` の `patterns`）。
- **安全上限**: `max_fallback_retries` を上書きしても、コード側で別モデル最大 2 回（計最大 3 モデル）の上限が強制されます。
- **`config/upstream.json`**: `~/.config/security-audit-orchestrator/` からの自動マージ対象外です（変更が必要な場合は環境変数 `SAO_UPSTREAM_CONFIG` で指定します）。

## テスト

一部の結合テストは管理済み upstream を参照するため、未取得の場合は先に `scripts/sync-upstream.sh` を実行してからテストを走らせてください。

```bash
npm test
for s in scripts/*.sh; do bash -n "$s" || exit 1; done
git diff --check
```

## ライセンス

[MIT License](LICENSE)（`config/upstream.json` で参照する `cloudflare/security-audit-skill` も MIT License）
