#!/usr/bin/env bash
# config/upstream.json で指定した Cloudflare security-audit-skill の最新版を専用ディレクトリへ取得・更新する。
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
cfg_file="${SAO_UPSTREAM_CONFIG:-$root/config/upstream.json}"

if [[ ! -f "$cfg_file" ]]; then
  echo "エラー: config/upstream.json が見つかりません: $cfg_file" >&2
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

IFS=$'\t' read -r repo_url branch skill_subpath < <(
  node -e '
    const fs = require("fs");
    const path = require("path");
    const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const repo = String(d.repository || "").trim();
    const br = String(d.branch || "main").trim();
    const sub = String(d.skill_subpath || "").trim();
    if (!repo || !br || /[\s~^:?*\[]/.test(br) || !sub || path.isAbsolute(sub) || sub.split(/[\\/]/).includes("..")) {
      process.stderr.write("エラー: config/upstream.json の形式が不正です\n");
      process.exit(1);
    }
    process.stdout.write(`${repo}\t${br}\t${sub}\n`);
  ' "$cfg_file"
)

data_dir="${XDG_DATA_HOME:-$HOME/.local/share}/security-audit-orchestrator"
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/security-audit-orchestrator"
raw_target="${SAO_UPSTREAM_ROOT:-$data_dir/vendor/security-audit-skill}"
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

is_valid_checkout() {
  is_own_git_root || return 1
  local cur
  cur=$(git --no-optional-locks -C "$target_dir" rev-parse --verify HEAD 2>/dev/null || true)
  [[ "$cur" =~ ^[0-9a-f]{40}$ && -f "$run_agents" ]] && is_clean_tracked
}

if $check_only; then
  if is_valid_checkout; then
    cur=$(git --no-optional-locks -C "$target_dir" rev-parse --verify HEAD)
    echo "upstream ok (${cur:0:12}, branch=${branch}) -> $target_dir"
    exit 0
  fi
  if [[ -d "$target_dir" ]]; then
    if ! is_own_git_root; then
      echo "upstream invalid: Git リポジトリではありません ($target_dir)" >&2
    elif ! is_clean_tracked; then
      echo "upstream modified: 追跡ファイルに変更または欠損があります ($target_dir)" >&2
    else
      echo "upstream incomplete: 主要ファイルが見つかりません ($run_agents)" >&2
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
      echo "エラー: 実行中の監査ジョブ（PID ${pid}）があるため upstream 更新を中止しました。完了後に再実行してください。" >&2
      exit 1
    fi
  done < <(find "$state_dir/runs" -maxdepth 2 -name "run.lock" -print0 2>/dev/null)
fi

export GIT_TERMINAL_PROMPT=0
mkdir -p "$(dirname "$target_dir")"

before=""
if [[ ! -e "$target_dir" ]]; then
  echo "upstream 取得中: ${repo_url} (${branch} 最新) -> $target_dir"
  git clone --quiet --depth 1 --branch "$branch" --single-branch "$repo_url" "$target_dir" </dev/null
  git -C "$target_dir" checkout --quiet --detach HEAD </dev/null
else
  if ! is_own_git_root; then
    echo "エラー: 既存ディレクトリが管理対象の Git リポジトリではないため上書きせず停止しました: $target_dir" >&2
    exit 1
  fi
  if ! is_clean_tracked; then
    echo "エラー: upstream 配置先に追跡ファイルの変更または欠損があります。退避または削除してから再実行してください: $target_dir" >&2
    exit 1
  fi
  cur_origin=$(git --no-optional-locks -C "$target_dir" remote get-url origin 2>/dev/null || true)
  default_target="$data_dir/vendor/security-audit-skill"
  if [[ "$target_dir" != "$default_target" && "$cur_origin" != "$repo_url" ]]; then
    echo "エラー: 既存 Git リポジトリの origin (${cur_origin:-なし}) が config/upstream.json (${repo_url}) と一致しません: $target_dir" >&2
    exit 1
  fi
  before=$(git --no-optional-locks -C "$target_dir" rev-parse --verify HEAD 2>/dev/null || true)
  git -C "$target_dir" fetch --quiet --depth 1 "$repo_url" "$branch" </dev/null
  git -C "$target_dir" checkout --quiet --detach FETCH_HEAD </dev/null
fi

if ! is_valid_checkout; then
  echo "エラー: upstream の取得または無改変・主要ファイル（$run_agents）の確認に失敗しました。" >&2
  exit 1
fi

after=$(git --no-optional-locks -C "$target_dir" rev-parse --verify HEAD)
if [[ -n "$before" && "$before" == "$after" ]]; then
  echo "upstream up-to-date (${after:0:12}, branch=${branch}) -> $target_dir"
elif [[ -n "$before" ]]; then
  echo "upstream updated (${before:0:12} -> ${after:0:12}, branch=${branch}) -> $target_dir"
else
  echo "upstream synced (${after:0:12}, branch=${branch}) -> $target_dir"
fi
