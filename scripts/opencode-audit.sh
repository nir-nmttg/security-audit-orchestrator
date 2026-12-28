#!/usr/bin/env bash
# OpenCode を監査対象ディレクトリで開き、/security-audit-orchestrator 実行を案内する補助スクリプト。
set -euo pipefail

target_dir="${1:-$PWD}"

if ! command -v opencode >/dev/null 2>&1; then
  echo "エラー: opencode が見つかりません。" >&2
  exit 1
fi

if ! [[ -d "$target_dir" ]]; then
  echo "エラー: 対象ディレクトリが存在しません: $target_dir" >&2
  exit 1
fi

echo "推奨ローカル LLM オーケストレーター: ollama/muse-glimmer-1.5:latest#high（コマンド定義に固定済み）"
echo "起動後、チャットで \`/security-audit-orchestrator\` を明示的に入力して監査を開始してください。"
exec opencode "$target_dir"
