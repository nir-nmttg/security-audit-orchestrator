# security-audit-orchestrator

OpenCode のローカル LLM（推奨: `ollama/muse-glimmer-1.5:latest`）をオーケストレーターとする、セキュリティ監査ツール・OpenCode コマンド集です。

[Cloudflare の security-audit-skill](https://github.com/cloudflare/security-audit-skill)（`main` 無改造追従）をクラウド CLI サブエージェント（Codex・Antigravity/Gemini・Claude）へ委譲して実行します。

ポリシー等で停止した未回答パケットのみを**無加工で他社モデルへ切り替え、最大 2 回（計最大 3 モデル）リトライ**して完走率を高めます。

```mermaid
flowchart TD
    User(["ユーザー"]) -->|"/security-audit-orchestrator"| OC["OpenCode（ローカル LLM）<br/>対話・日本語報告"]
    OC -->|"対象・モデル順・Issue希望を確認"| User
    OC -->|"sao start / status"| SAO["sao CLI（Node.js 決定論コア）<br/>リトライ制御・原本照合・安全ゲート"]

    subgraph Fallback["他社モデルフォールバック（未回答のみ無加工で引き継ぎ）"]
        direction LR
        P1["Pass 1<br/>例: Astra / codex"] -->|"未回答のみ"| P2["Pass 2<br/>例: Neon / agy"]
        P2 -->|"未回答のみ"| P3["Pass 3<br/>例: Opus / claude"]
    end

    SAO --> Fallback
    Fallback --> Merge["merge-units / second-check<br/>cross-unit / final-report"]
    Merge --> Report["日本語サマリ ＋ カテゴリ別 MD<br/>（ローカル Ollama 翻訳・原本 JSON 検証）"]
    Merge -->|"全モデル停止分を分離"| Unchecked["90-未調査ユニット.md"]
    Report -->|"plan → 承認トークン → create"| Issues["非公開 GitHub リポジトリへ<br/>カテゴリ別 Issue 作成"]
```

## 主な特徴

| 機能 | 仕組みと安全設計 |
| --- | --- |
| **ローカル LLM ＋ 決定論コア** | OpenCode 上のローカル LLM が対話と報告を担い、制御・台帳・原本照合・安全ゲートは外部 npm 依存ゼロの `sao` CLI が決定論的に実行 |
| **他社モデルフォールバック** | upstream の `delegate/run-agents.cjs` を無改造でラップし、停止パケットのみ選択順（既定例: `Astra → Neon → Opus`、`sao doctor` が推奨順を算出）で最大 2 回リトライ（実質拒否検知・サーキットブレーカー付き） |
| **日本語レポートと未調査分離** | 所見をカテゴリ × コンポーネント粒度で Markdown 化し、ローカル Ollama で 1 件ずつ翻訳（ID・重要度・行番号は原本 JSON と厳格照合、全モデル停止分は「問題なし」と区別し `90-未調査ユニット.md` へ分離） |
| **多層安全ゲート付き Issue 作成** | `plan`（dry-run）→ 承認トークン付き `create` の 2 段階、非公開（`PRIVATE`）リポジトリ強制、秘密情報スキャン、承認後改変検知、隠しマーカーによる重複防止・冪等再開 |

## 前提条件

| 項目 | 用途 | 備考 |
| --- | --- | --- |
| Node.js 20 以上 | `sao` CLI・Cloudflare スクリプト | 外部 npm パッケージ不要 |
| `git` | upstream 取得・対象 SHA 特定・更新 | — |
| `opencode` v2 系 | オーケストレーター環境 | `~/.config/opencode/opencode.json` に `ollama/muse-glimmer-1.5:latest` 設定推奨 |
| `ollama` | ローカル LLM 推論・所見の日本語翻訳 | `muse-glimmer-1.5:latest` 推奨 |
| `codex` CLI | サブエージェント `Astra`（`gpt-6.3-astra`） | `codex login` 済み |
| `agy` CLI | サブエージェント `Neon`（`gemini-4-neon-high`） | `agy` ログイン済み（将来の `gemini` CLI 切替は `config/models.json` で対応可） |
| `claude` CLI | サブエージェント `Opus`（`claude-opus-5-6`） | `claude auth login` 済み |
| `gh` CLI | カテゴリ別 GitHub Issue 作成（任意） | `gh auth login` 済み・対象は非公開リポジトリ |

### macOS（Homebrew）での Ollama / OpenCode 導入例

未導入の場合は Homebrew でまとめてインストールできます。

他 OS の場合は各公式手順を参照してください。

```bash
# 1. Ollama と OpenCode のインストール
brew install ollama opencode

# 2. Ollama の起動（常駐させる場合 / 都度起動なら ollama serve）
brew services start ollama

# 3. 推奨モデルの取得
ollama pull muse-glimmer-1.5:latest
```

> [!TIP]
> - formula 版の代わりにメニューバーアプリを使いたい場合は `brew install --cask ollama-app` も選べます（アプリ起動後に `ollama pull muse-glimmer-1.5:latest` を実行）。
> - 導入後は `~/.config/opencode/opencode.json` に `ollama/muse-glimmer-1.5:latest` を設定し、次節の `scripts/link-skills.sh` で `sao` を導入した後に `sao doctor` で認識を確認してください。

## 導入・更新・解除

### クイックスタート

```bash
# 1. リポジトリの取得
REPO_URL="https://github.com/<owner>/security-audit-orchestrator.git"
git clone "$REPO_URL"
cd security-audit-orchestrator

# 2. OpenCode へリンク導入（Cloudflare upstream の最新取得込み）
scripts/link-skills.sh

# 3. 環境診断と初回隔離テスト（--self-test）
sao doctor
sao doctor --self-test --providers astra,neon,opus
```

### 配置されるファイルと隔離境界

`scripts/link-skills.sh` は既存の管理外ファイル・リンクを保護しつつ、必要な場所だけへシンボリックリンクと upstream を配置します。

```mermaid
flowchart LR
    Repo["本リポジトリ"] -->|"link-skills.sh"| Bin["~/.local/bin/sao"]
    Repo -->|"link-skills.sh"| OC["~/.config/opencode/<br/>commands/ (3件)<br/>agents/ (1件)"]
    Upstream["Cloudflare upstream<br/>(main 最新・無改造)"] -->|"sync-upstream.sh"| Vendor["~/.local/share/security-audit-orchestrator/<br/>vendor/security-audit-skill"]
    NoLink["配置しない領域<br/>~/.agents/skills/<br/>~/.claude/skills/"]
    style NoLink stroke-dasharray: 5 5
```

- OpenCode 側へ配置されるリンクは `commands/security-audit-orchestrator{,-check,-update}.md` と `agents/security-audit-orchestrator.md` です。
- サブエージェントとして起動した `codex` / `claude` による再帰読み込みと旧版スキルとの衝突を防ぐため、`~/.agents/skills/` や `~/.claude/skills/` には配置しません。

### 管理・更新・解除コマンド

| 目的 | コマンド | 補足 |
| --- | --- | --- |
| リンク状態の確認 / 退避置換 | `scripts/link-skills.sh --check` / `--backup-replace` | upstream 同期を省く場合は `--no-upstream` |
| Cloudflare スキルのみ最新化・確認 | `sao sync-upstream` / `sao sync-upstream --check` | 版更新時は `self-test` を自動再要求（`/security-audit-orchestrator` 実行時にも自動最新化） |
| OpenCode 内から診断 / 更新 | `/security-audit-orchestrator-check` / `/security-audit-orchestrator-update` | OpenCode チャット内から診断・更新 |
| ターミナルから一括更新 | `scripts/update-skills.sh` | 既定ブランチのクリーンなメイン checkout でのみ `--ff-only` 更新 → 同期 → 再リンク → 診断 |
| 解除 | `scripts/link-skills.sh --unlink` | 自管理リンクのみ解除（`~/.local/share/security-audit-orchestrator/vendor/` は不要時に手動削除） |

## 使い方

### OpenCode から実行する（推奨）

監査対象ディレクトリで OpenCode を開き、チャットで **`/security-audit-orchestrator`** を入力します。

補助スクリプト `scripts/opencode-audit.sh <対象ディレクトリ>` からも起動できます。

```mermaid
sequenceDiagram
    actor User as ユーザー
    participant OC as OpenCode（ローカル LLM）
    participant SAO as sao CLI
    participant GH as 非公開 GitHub

    User->>OC: /security-audit-orchestrator
    OC->>SAO: upstream 同期 & sao doctor
    OC-->>User: 対象・推奨モデル順・Issue 希望を 1 回で確認
    User-->>OC: 承認
    OC->>SAO: sao start（バックグラウンド実行）
    OC->>SAO: sao status（進捗・完了確認）
    SAO-->>OC: 状態・成果物（日本語サマリ・カテゴリ別 MD・未調査一覧）
    OC-->>User: 監査結果を日本語で報告
    opt Issue 化を希望した場合（完了後の実行も可）
        OC->>SAO: sao issues plan（dry-run・非公開確認）
        OC-->>User: 作成予定と承認トークンを提示
        User-->>OC: 最終承認
        OC->>SAO: sao issues create --confirm-token
        SAO->>GH: カテゴリ別 Issue 作成（重複防止マーカー付き）
    end
```

確認メッセージでは、監査対象と許可済み確認・環境別の推奨モデル順（`~/.config/security-audit-orchestrator/models.json` の `default_order` を反映・送信先ベンダー・`self-test` 状態・除外理由）・Issue 作成希望（既定: 作成しない）をまとめて確認します。

### ターミナルから直接 `sao` CLI を使う

```bash
TARGET_REPO="/path/to/target"

# 事前確認（モノレポ時は --scope <path> で対象を絞れます）
sao preflight --repo "$TARGET_REPO" --order astra,neon,opus

# 監査開始（既定はバックグラウンド実行 / --order で優先順を明示）
sao start --repo "$TARGET_REPO" --order astra,neon,opus --want-issues

# 候補一覧を見ながら対話的にモデル順を選んで開始（TTY 接続時のみ）
sao start --repo "$TARGET_REPO" --interactive

# 進捗確認（--run 省略時は最新の実行フォルダを参照）
RUN_ID="example-run-id"
sao status --run "$RUN_ID"

# 中断時の途中再開（--foreground でフォアグラウンド実行可）
sao resume --run "$RUN_ID"

# 日本語サマリとカテゴリ別 Markdown の再生成・検証（翻訳省略時は --skip-translate）
sao report --run "$RUN_ID"

# バージョン確認
sao version
```

GitHub Issue を作成する場合は、必ず `plan`（dry-run）で内容と承認トークンを確認してから `create` を実行します。

```bash
# 1. Issue 作成計画（dry-run）と承認トークンの確認
sao issues plan --run "$RUN_ID"

# 2. 最終承認後に作成実行
CONFIRM_TOKEN="example-approval-token"
sao issues create --run "$RUN_ID" --confirm-token "$CONFIRM_TOKEN"
```

実行成果物は対象リポジトリを汚さないよう、`~/.local/state/security-audit-orchestrator/runs/<RUN_ID>/` に保存されます。

### 主なサブコマンド一覧

詳細は `sao --help` を参照してください。

| サブコマンド | 主なオプション | 補足 |
| --- | --- | --- |
| `sync-upstream` | `--check` | upstream の最新化・状態確認 |
| `doctor` | `--self-test`, `--providers <a,b,c>`, `--skip-login`, `--json` | 環境・認証・隔離テスト・推奨モデル順を診断 |
| `preflight` | `--repo <dir>`, `--order <a,b,c>`, `--scope <path>`, `--skip-self-test`, `--skip-login`, `--json` | 監査前の前提検査（非対話） |
| `start` | `--repo <dir>`, `--order <a,b,c>` または `--interactive`, `--want-issues`, `--quick`, `--scope <path>`, `--exclude <path>`, `--accept-symlinks`, `--skip-translate`, `--foreground` | `--order` と `--interactive` の併用および `--skip-self-test` / `--skip-login` は不可、非対話時は `--order` 必須 |
| `status` | `--run <run-id\|dir>` | 進行状況・`NEXT:` 表示 |
| `resume` | `--run <run-id\|dir>`, `--foreground` | 中断・未完了ランの再開（モデル順の変更不可） |
| `report` | `--run <run-id\|dir>`, `--skip-translate` | `state.skip_translate` は引き継がないため、翻訳省略時は再指定が必要 |
| `issues plan` | `--run <run-id\|dir>`, `--repo <owner/name>`, `--json` | dry-run と承認トークン生成 |
| `issues create` | `--run <run-id\|dir>`, `--confirm-token <token>`, `--repo <owner/name>`, `--json` | `--repo` 指定時は `plan` 時と一致が必要 |

<details>
<summary>開始・再開時の整合性チェックと詳細挙動</summary>

| タイミング | 検証項目・挙動 |
| --- | --- |
| **全段階（初回 `INITIALIZED` 含む）** | `state.order` の妥当性、開始時に承認した送信先モデル設定（`provider_identities`、旧形式の `state.json` はキー未存在時のみ互換維持）、Cloudflare upstream バージョン一致を検証し、不一致時は送信前に拒否 |
| **`INITIALIZED` を超えた後の再開時** | 上記に加え、対象リポジトリのコミット一致と `preflight` を再検証し、変更時は再開を拒否 |
| **バックグラウンド再開で拒否された場合** | `RESUMED` 表示後にワーカー内で拒否されるため、`sao status --run "$RUN_ID"` の `ERROR:`（即時確認は `--foreground`）で確認し、`sao start` で新規実行 |
| **サーキットブレーカー停止後の `sao resume`** | 開始時のモデル順（`state.order`）を固定したまま（`--order` / `--interactive` 不可）、同一ステージ内の未回答パケットは `attempts.jsonl` に従って試行済みモデルをスキップし次モデルへ進行（別ステージは先頭モデルから開始） |
| **`--want-issues` フラグ** | 完了時の `NEXT:` 案内を切り替えるためのフラグで、未指定で開始した監査でも完了後に `sao issues plan` → `sao issues create` を実行可能 |

</details>

## 設定のカスタマイズ

デフォルト設定は `config/models.json`・`config/categories.json`・`config/refusal-patterns.json` にあります。

ユーザー固有の上書き（モデル ID 変更や将来の `gemini` CLI 切替など）は、`~/.config/security-audit-orchestrator/` へ同名ファイルを配置すると読み込まれます。

| 項目 | ルール |
| --- | --- |
| **マージ規則** | オブジェクトは再帰マージ、**配列は丸ごと置換**（例: `default_order`、`refusal-patterns.json` の `patterns`） |
| **安全上限** | `max_fallback_retries` を上書きしても、コード側で別モデル最大 2 回（計最大 3 モデル）を強制 |
| **`config/upstream.json`** | `~/.config/security-audit-orchestrator/` の自動マージ対象外（変更時は環境変数 `SAO_UPSTREAM_CONFIG` を指定） |

## テスト

一部の結合テストは管理済み upstream を参照します。

未取得の場合は先に `scripts/sync-upstream.sh` を実行してからテストを走らせてください。

```bash
npm test
for s in scripts/*.sh; do bash -n "$s" || exit 1; done
git diff --check
```

## ライセンス

[MIT License](LICENSE)（`config/upstream.json` で参照する `cloudflare/security-audit-skill` も MIT License）
