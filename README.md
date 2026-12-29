# security-audit-orchestrator

OpenCode のローカル LLM（推奨: `ollama/muse-glimmer-1.5:latest`）をオーケストレーターとし、[Cloudflare の security-audit-skill](https://github.com/cloudflare/security-audit-skill) によるセキュリティ監査をクラウド CLI サブエージェント（Codex・Antigravity/Gemini・Claude）へ委譲するツール・OpenCode コマンド集です。

個別ユニットの調査中にサイバーセキュリティポリシー等でサブエージェントが停止した場合、**未回答のパケットのみを無加工で別モデル（他社モデル）へ切り替え、最大 2 回（計最大 3 モデル）リトライ**して完走率を高めます。

```mermaid
flowchart TD
    User(["ユーザー"]) -->|"/security-audit-orchestrator"| OC["OpenCode（ローカル LLM）<br/>ollama/muse-glimmer-1.5:latest"]
    OC -->|"優先順・Issue希望を確認"| User
    OC -->|"sao start / status"| SAO["sao CLI（Node.js 決定論コア）"]
    SAO --> Pass1["Pass 1: 第1モデル（推奨 Astra / codex）"]
    Pass1 -->|"未回答のみ"| Pass2["Pass 2: 第2モデル（推奨 Neon / agy）"]
    Pass2 -->|"未回答のみ"| Pass3["Pass 3: 第3モデル（推奨 Opus / claude）"]
    Pass1 & Pass2 & Pass3 --> Merge["merge-units / second-check / cross-unit / final-report"]
    Merge --> Report["日本語サマリ ＋ カテゴリ別 Markdown<br/>＋ 90-未調査ユニット.md"]
    Report -->|"事前希望あり ＋ 最終承認"| Issues["非公開リポジトリへカテゴリ別 GitHub Issue 作成"]
```

## 主な特徴

- **ローカル LLM オーケストレーター + 決定論コア (`sao`)**: OpenCode 上のローカル LLM（`Muse Glimmer 1.5`）が対話と日本語報告を担当し、リトライ制御・台帳記録・原本照合・Issue 安全ゲートは Node.js 標準ライブラリのみで構成された `sao` CLI が決定論的に実行します。
- **他社モデルフォールバック（最大 2 回リトライ）**: Cloudflare `security-audit-skill` の最新版（`main` 追従）に含まれる `delegate/run-agents.cjs` を無改造でラップし、停止したパケットのみを優先順（推奨: `Astra → Neon → Opus`）で他社モデルへ引き継ぎます。有効 JSON を装った実質拒否の検知や、大量失敗時のサーキットブレーカーも備えています。
- **日本語レポートとカテゴリ別 Markdown**: 所見を「まとめて対応できる粒度（カテゴリ × コンポーネント）」に仕分けて Markdown 化し、所見 1 件ごとにローカル Ollama で日本語翻訳します（ID・重要度・ファイル行番号は原本 JSON から厳格に検証）。全モデルで停止した項目は `90-未調査ユニット.md` へ分離し、「問題なし」と誤認させません。
- **多層安全ゲート付き GitHub Issue 作成**: 事前確認と作成直前の承認トークンによる 2 段階確認、非公開（`PRIVATE`）リポジトリ強制チェック、秘密情報スキャン、隠しマーカーによる重複防止・冪等再開を実装しています。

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
git clone <リポジトリURL>
cd security-audit-orchestrator
```

### 2. OpenCode へリンク導入（Cloudflare upstream の最新取得込み）

```bash
scripts/link-skills.sh
```

以下がシンボリックリンクで配置され、あわせて `config/upstream.json` で指定した Cloudflare `security-audit-skill` の最新版（`main`）が `~/.local/share/security-audit-orchestrator/vendor/security-audit-skill` へ自動取得されます（既存の管理外ファイル・リンクは上書きせず保護します。リンクの退避置換は `--backup-replace`、upstream 同期を省略する場合は `--no-upstream` を指定してください）。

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

- **Cloudflare スキルだけ最新化**: `sao sync-upstream`（`/security-audit-orchestrator` 実行時にもステップ 1 で自動最新化されます。バージョンが上がった際は `self-test` が自動で再要求されます）
- **OpenCode 内から更新**: `/security-audit-orchestrator-update`
- **OpenCode 内から診断**: `/security-audit-orchestrator-check`
- **ターミナルから更新**: `scripts/update-skills.sh`（既定ブランチのクリーンなメイン checkout でのみ `--ff-only` 更新 → upstream 同期 → 再リンク → 診断を実行）
- **解除**: `scripts/link-skills.sh --unlink`（自管理リンクのみ解除。`~/.local/share/security-audit-orchestrator/vendor/` は不要時に手動削除可）

## 使い方

### OpenCode から明示的に実行する（推奨）

1. 監査したいプロジェクトで OpenCode を開きます（補助スクリプト: `scripts/opencode-audit.sh <対象ディレクトリ>`）。
2. チャットで **`/security-audit-orchestrator`** を明示的に入力します。
3. オーケストレーターが以下を 1 回で質問します。
   - 監査対象ディレクトリと自社・許可済み確認
   - サブエージェントの優先順位（推奨: `Astra → Neon → Opus`）
   - カテゴリ別 Markdown ごとの GitHub Issue 作成希望（はい / いいえ）
4. バックグラウンドで監査が実行され、完了後に日本語サマリ・カテゴリ別 Markdown・未調査ユニット一覧が報告されます。
5. 事前に Issue 化を希望していた場合、`sao issues plan` で作成予定一覧と非公開リポジトリ確認結果が提示され、最終承認後に Issue が作成されます。

### ターミナルから直接 `sao` CLI を使う

```bash
# 事前確認
sao preflight --repo /path/to/target --order astra,neon,opus

# 監査開始（バックグラウンド実行）
sao start --repo /path/to/target --order astra,neon,opus --want-issues

# 進捗確認
sao status --run <RUN_ID>

# 中断時の途中再開
sao resume --run <RUN_ID>

# Issue 作成計画（dry-run）→ 最終作成
sao issues plan --run <RUN_ID>
sao issues create --run <RUN_ID> --confirm-token <TOKEN>
```

実行成果物は対象リポジトリを汚さないよう `~/.local/state/security-audit-orchestrator/runs/<RUN_ID>/` に保存されます。

## 設定のカスタマイズ

デフォルト設定は `config/models.json`・`config/categories.json`・`config/refusal-patterns.json` にあります。
ユーザー固有の上書き（モデル ID 変更や将来的な `gemini` CLI 切替など）は、`~/.config/security-audit-orchestrator/models.json` 等を配置するとマージして読み込まれます。

## テスト

```bash
npm test
```

## ライセンス

[MIT License](LICENSE)（`config/upstream.json` で参照する `cloudflare/security-audit-skill` も MIT License）
