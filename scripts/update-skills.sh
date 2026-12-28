#!/usr/bin/env bash
# リポジトリを origin の既定ブランチまで fast-forward し、submodule 同期・再リンク・診断を実行する。
set -euo pipefail

script_root=$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
marker=".security-audit-orchestrator-root"

if [[ ! -f "$script_root/$marker" ]]; then
  echo "エラー: リポジトリルートを確認できません: $script_root" >&2
  exit 1
fi

resolve_main_checkout() {
  local dir=$1 git_dir common_dir entry
  git_dir=$(git -C "$dir" rev-parse --path-format=absolute --git-dir 2>/dev/null) || return 1
  common_dir=$(git -C "$dir" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || return 1
  if [[ "$git_dir" == "$common_dir" ]]; then
    printf '%s' "$dir"
    return 0
  fi
  if IFS= read -r -d '' entry < <(git -C "$dir" worktree list --porcelain -z 2>/dev/null) && [[ "$entry" == "worktree "* ]]; then
    printf '%s' "${entry#worktree }"
    return 0
  fi
  return 1
}

check_active_run_locks() {
  local runs_dir=$1 lock_file pid
  [[ -d "$runs_dir" ]] || return 0
  while IFS= read -r -d '' lock_file; do
    pid=$(node -e 'try { const d = JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if (Number.isInteger(d.pid)) console.log(d.pid); } catch {}' "$lock_file" 2>/dev/null || true)
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      echo "実行中の監査ジョブ（PID ${pid}, ${lock_file}）があるため更新を中止しました。完了後に再実行してください。" >&2
      return 1
    else
      echo "注: 停止済みプロセスの古いロックを検出しました（無視して続行します）: ${lock_file}" >&2
    fi
  done < <(find "$runs_dir" -maxdepth 2 -name "run.lock" -print0 2>/dev/null)
  return 0
}

main() {
  local repo_root default_branch branch before after target remote_head
  local state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/security-audit-orchestrator"

  if ! command -v git >/dev/null 2>&1; then
    echo "## 更新"
    echo
    echo "\`git\` が見つからないため更新を中止しました。"
    exit 1
  fi

  if ! repo_root=$(resolve_main_checkout "$script_root"); then
    echo "## 更新"
    echo
    echo "メイン checkout を特定できないため更新を見送りました。"
    exit 1
  fi

  if [[ "$repo_root" != "$script_root" ]]; then
    echo "git worktree から呼ばれたため、メイン checkout（${repo_root}）で実行します。"
  fi

  if ! check_active_run_locks "$state_dir/runs"; then
    exit 1
  fi

  export GIT_TERMINAL_PROMPT=0
  branch=$(git -C "$repo_root" symbolic-ref --short -q HEAD 2>/dev/null || true)

  echo "## 更新"
  echo
  if ! remote_head=$(git -C "$repo_root" ls-remote --symref origin HEAD </dev/null 2>&1); then
    echo "origin に接続できないため更新を中止しました。"
    echo '```text'
    echo "$remote_head"
    echo '```'
    exit 1
  fi

  default_branch=$(awk -F '\t' '$2=="HEAD" && $1 ~ /^ref: refs\/heads\// {sub(/^ref: refs\/heads\//, "", $1); print $1}' <<<"$remote_head")
  if [[ -z "$default_branch" ]] || ! git check-ref-format "refs/heads/$default_branch"; then
    echo "origin の既定ブランチを特定できないため更新を中止しました。"
    exit 1
  fi

  if [[ "$branch" != "$default_branch" ]]; then
    echo "メイン checkout が ${branch:-detached HEAD} にあり、既定ブランチ（${default_branch}）ではないため更新を中止しました。"
    exit 1
  fi

  if ! git -C "$repo_root" diff --quiet || ! git -C "$repo_root" diff --cached --quiet; then
    echo "追跡ファイルに未コミットの変更があるため更新を中止しました。"
    exit 1
  fi

  before=$(git -C "$repo_root" rev-parse --verify HEAD)
  git -C "$repo_root" fetch --quiet origin "+refs/heads/$default_branch:refs/remotes/origin/$default_branch" </dev/null
  target=$(git -C "$repo_root" rev-parse --verify "refs/remotes/origin/$default_branch")
  if ! git -C "$repo_root" merge-base --is-ancestor "$before" "$target"; then
    echo "ローカルの ${default_branch} から origin/${default_branch} へ fast-forward できないため中止しました。"
    exit 1
  fi

  git -C "$repo_root" merge --ff-only --no-autostash "$target" </dev/null
  after=$(git -C "$repo_root" rev-parse --verify HEAD)
  if [[ "$before" == "$after" ]]; then
    echo "更新なし（${after:0:12}）。"
  else
    echo "${before:0:12} → ${after:0:12} に更新しました。"
  fi
  git -C "$repo_root" submodule sync --recursive </dev/null
  git -C "$repo_root" submodule update --init --recursive </dev/null

  echo
  echo "## リンク"
  echo
  bash "$repo_root/scripts/link-skills.sh"

  echo
  echo "## 診断"
  echo
  node "$repo_root/bin/sao" doctor
}

main "$@"
