#!/usr/bin/env bash
# upstream.lock.json にピン留めされた Cloudflare security-audit-skill を専用ディレクトリへ取得・検証する。
#
# 使い方:
#   scripts/sync-upstream.sh [--check]
set -euo pipefail

usage='使い方: scripts/sync-upstream.sh [--check]'
check_only=false

for arg in "$@"; do
  case "$arg" in
    -h|--help) echo "$usage"; exit 0 ;;
    --check) check_only=true ;;
    *) echo "不明な引数: $arg" >&2; echo "$usage" >&2; exit 2 ;;
  esac
done

root=$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
lock_file="${SAO_UPSTREAM_LOCK:-$root/upstream.lock.json}"

if [[ ! -f "$lock_file" ]]; then
  echo "エラー: upstream.lock.json が見つかりません: $lock_file" >&2
  exit 1
fi

if ! command -v node >/dev/null 2>&1; then
  echo "エラー: node が見つかりません。" >&2
  exit 1
fi

if ! command -v git >/dev/null 2>&1; then
  echo "エラー: git が見つかりません。" >&2
  exit 1
fi

# upstream.lock.json から安全に値を読み出し、形式・相対パスを検証する
IFS=$'\t' read -r repo_url locked_commit skill_subpath < <(
  node -e '
    const fs = require("fs");
    const path = require("path");
    const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const commit = String(d.commit || "").toLowerCase();
    const sub = String(d.skill_subpath || "");
    if (!d.repository || !/^[0-9a-f]{40}$/.test(commit) || !sub || path.isAbsolute(sub) || sub.split(/[\\/]/).includes("..")) {
      process.stderr.write("エラー: upstream.lock.json の形式が不正です\n");
      process.exit(1);
    }
    process.stdout.write(`${d.repository}\t${commit}\t${sub}\n`);
  ' "$lock_file"
)

data_dir="${XDG_DATA_HOME:-$HOME/.local/share}/security-audit-orchestrator"
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/security-audit-orchestrator"
raw_target="${SAO_UPSTREAM_ROOT:-$data_dir/vendor/security-audit-skill}"
# 末尾スラッシュを除去してディレクトリ向けシンボリックリンクも確実に -L で検知する
target_dir="$raw_target"
while [[ "$target_dir" != "/" && "$target_dir" == */ ]]; do
  target_dir="${target_dir%/}"
done

run_agents="$target_dir/$skill_subpath/delegate/run-agents.cjs"

# シンボリックリンク・非ディレクトリは --check / 通常同期いずれでも最優先で拒否する
if [[ -L "$target_dir" || ( -e "$target_dir" && ! -d "$target_dir" ) ]]; then
  echo "エラー: upstream 配置先がシンボリックリンクまたは通常ファイルのため拒否しました: $target_dir" >&2
  exit 1
fi

is_clean_tracked() {
  local out
  out=$(git --no-optional-locks -C "$target_dir" status --porcelain --untracked-files=no 2>/dev/null) || return 1
  [[ -z "$out" ]]
}

is_own_git_root() {
  [[ -d "$target_dir/.git" || -f "$target_dir/.git" ]] || return 1
  local top phys
  top=$(git --no-optional-locks -C "$target_dir" rev-parse --show-toplevel 2>/dev/null) || return 1
  phys=$(cd -P "$target_dir" 2>/dev/null && pwd) || return 1
  [[ "$top" == "$phys" ]]
}

is_synced() {
  is_own_git_root || return 1
  local cur
  cur=$(git --no-optional-locks -C "$target_dir" rev-parse --verify HEAD 2>/dev/null || true)
  [[ "$cur" == "$locked_commit" && -f "$run_agents" ]] && is_clean_tracked
}

if is_synced; then
  echo "upstream ok (${locked_commit:0:12}) -> $target_dir"
  exit 0
fi

if $check_only; then
  if [[ -d "$target_dir" ]]; then
    if ! is_own_git_root; then
      echo "upstream invalid: Git リポジトリではありません ($target_dir)" >&2
    elif ! is_clean_tracked; then
      echo "upstream modified: 追跡ファイルに変更または欠損があります ($target_dir)" >&2
    else
      cur=$(git --no-optional-locks -C "$target_dir" rev-parse --verify HEAD 2>/dev/null || echo "unknown")
      echo "upstream mismatch: current=${cur:0:12} expected=${locked_commit:0:12} ($target_dir)" >&2
    fi
  else
    echo "upstream missing: $target_dir（${root}/scripts/sync-upstream.sh を実行してください）" >&2
  fi
  exit 1
fi

# 実行中の監査ジョブがある場合は共有 upstream の切替を拒否する
if [[ -d "$state_dir/runs" ]]; then
  while IFS= read -r -d '' lock_path; do
    pid=$(node -e 'try { const d = JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if (Number.isInteger(d.pid)) console.log(d.pid); } catch {}' "$lock_path" 2>/dev/null || true)
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      echo "エラー: 実行中の監査ジョブ（PID ${pid}）があるため upstream 同期を中止しました。完了後に再実行してください。" >&2
      exit 1
    fi
  done < <(find "$state_dir/runs" -maxdepth 2 -name "run.lock" -print0 2>/dev/null)
fi

export GIT_TERMINAL_PROMPT=0
mkdir -p "$(dirname "$target_dir")"

if [[ ! -e "$target_dir" ]]; then
  echo "upstream 取得中: ${repo_url} (${locked_commit:0:12}) -> $target_dir"
  git clone --quiet --no-checkout "$repo_url" "$target_dir" </dev/null
else
  if ! is_own_git_root; then
    echo "エラー: 既存ディレクトリが管理対象の Git リポジトリではないため上書きせず停止しました: $target_dir" >&2
    exit 1
  fi
  if ! is_clean_tracked; then
    echo "エラー: upstream 配置先に追跡ファイルの変更または欠損があります。退避または削除してから再実行してください: $target_dir" >&2
    exit 1
  fi
  # 管理外のリポジトリを誤操作しないよう origin URL を検証する（SAO_UPSTREAM_ROOT で別場所を指定された場合の保護）
  cur_origin=$(git --no-optional-locks -C "$target_dir" remote get-url origin 2>/dev/null || true)
  default_target="$data_dir/vendor/security-audit-skill"
  if [[ "$target_dir" != "$default_target" && "$cur_origin" != "$repo_url" ]]; then
    echo "エラー: 既存 Git リポジトリの origin (${cur_origin:-なし}) が upstream.lock.json (${repo_url}) と一致しません: $target_dir" >&2
    exit 1
  fi
fi

# 対象コミットが手元になければ lock の URL から直接取得する（URL 変更にも追従）
if ! git -C "$target_dir" cat-file -e "${locked_commit}^{commit}" 2>/dev/null; then
  git -C "$target_dir" fetch --quiet "$repo_url" "$locked_commit" </dev/null 2>/dev/null \
    || git -C "$target_dir" fetch --quiet "$repo_url" '+refs/heads/*:refs/remotes/origin/*' </dev/null
fi

git -C "$target_dir" checkout --quiet --detach "$locked_commit" </dev/null

if ! is_synced; then
  echo "エラー: upstream のチェックアウトまたは無改変・主要ファイル（$run_agents）の確認に失敗しました。" >&2
  exit 1
fi

echo "upstream synced (${locked_commit:0:12}) -> $target_dir"
