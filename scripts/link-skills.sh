#!/usr/bin/env bash
# OpenCode 用コマンド・エージェント定義と専用 CLI (sao) をシンボリックリンクで導入・解除する。
#
# 使い方:
#   scripts/link-skills.sh [--backup-replace] [--no-upstream]
#   scripts/link-skills.sh --unlink
#   scripts/link-skills.sh --check [--no-upstream]
set -euo pipefail

usage='使い方: scripts/link-skills.sh [--backup-replace] [--no-upstream] | --unlink | --check [--no-upstream]'
mode="install"
backup_replace=false
sync_upstream=true

for arg in "$@"; do
  case "$arg" in
    -h|--help) echo "$usage"; exit 0 ;;
    --backup-replace)
      $backup_replace && { echo "$usage" >&2; exit 2; }
      backup_replace=true ;;
    --no-upstream)
      $sync_upstream || { echo "$usage" >&2; exit 2; }
      sync_upstream=false ;;
    --unlink)
      [[ $mode == install ]] || { echo "$usage" >&2; exit 2; }
      mode="unlink" ;;
    --check)
      [[ $mode == install ]] || { echo "$usage" >&2; exit 2; }
      mode="check" ;;
    *)
      echo "不明な引数: $arg" >&2
      echo "$usage" >&2
      exit 2 ;;
  esac
done

if [[ $mode != install ]] && $backup_replace; then
  echo "$usage" >&2
  exit 2
fi
if [[ $mode == unlink ]] && ! $sync_upstream; then
  echo "$usage" >&2
  exit 2
fi

root=$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
marker=".security-audit-orchestrator-root"

if [[ ! -f "$root/$marker" ]]; then
  echo "エラー: リポジトリルートを確認できません（$marker がありません）: $root" >&2
  exit 1
fi

if git_dir=$(git -C "$root" rev-parse --path-format=absolute --git-dir 2>/dev/null) &&
   common_dir=$(git -C "$root" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) &&
   [[ "$git_dir" != "$common_dir" ]]; then
  echo "警告: git worktree から実行しています（worktree を削除するとリンク切れになります）。" >&2
fi

opencode_dir="${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}"
bin_dir="${SAO_BIN_DIR:-$HOME/.local/bin}"
backup_root="${XDG_STATE_HOME:-$HOME/.local/state}/security-audit-orchestrator/backup"

# 生存リンクは管理元リポジトリにマーカーがあること、壊れたリンクはこのリポジトリ配下を指していることのみ自管理とみなす
is_self_managed_link() {
  local dest=$1 rel_suffix=$2 target repo_base
  [[ -L "$dest" ]] || return 1
  target=$(readlink "$dest") || return 1
  [[ "$target" == /*"/$rel_suffix" ]] || return 1
  repo_base=${target%"/$rel_suffix"}
  if [[ "$repo_base" == "$root" ]]; then
    return 0
  fi
  [[ -e "$dest" && -f "$repo_base/$marker" ]]
}

backup_existing() {
  local dest=$1 stamp bdir base out
  stamp=$(date +%Y%m%d%H%M%S)
  bdir="${backup_root}/${stamp}"
  mkdir -p "$bdir" || return 1
  base=$(basename "$dest")
  out="${bdir}/${base}"
  while [[ -e "$out" || -L "$out" ]]; do
    out="${out}.1"
  done
  mv -- "$dest" "$out" || return 1
  echo "backup   $dest -> $out" >&2
}

link_one() {
  local src_rel=$1 dest_dir=$2 name=$3
  local src="$root/$src_rel" dest="$dest_dir/$name" current

  if [[ ! -e "$src" ]]; then
    echo "エラー: リンク元が存在しません: $src" >&2
    return 1
  fi

  mkdir -p "$dest_dir" || return 1

  if [[ -L "$dest" ]]; then
    current=$(readlink "$dest") || return 1
    if [[ "$current" == "$src" ]]; then
      echo "linked   $name ($dest)"
      return 0
    fi
    if is_self_managed_link "$dest" "$src_rel"; then
      ln -sfn "$src" "$dest" || return 1
      echo "relinked $name ($dest)"
      return 0
    fi
    if $backup_replace; then
      backup_existing "$dest" || return 1
      ln -s "$src" "$dest" || return 1
      echo "added    $name ($dest)"
      return 0
    fi
    echo "skip     $name: 管理外のリンクを保持します（${current}）。置換するには --backup-replace を指定してください。" >&2
    return 0
  elif [[ -e "$dest" ]]; then
    if $backup_replace; then
      backup_existing "$dest" || return 1
      ln -s "$src" "$dest" || return 1
      echo "added    $name ($dest)"
      return 0
    fi
    echo "skip     $name: 既存ファイル/ディレクトリを保持します（${dest}）。置換するには --backup-replace を指定してください。" >&2
    return 0
  fi

  ln -s "$src" "$dest" || return 1
  echo "added    $name ($dest)"
}

unlink_one() {
  local src_rel=$1 dest_dir=$2 name=$3
  local dest="$dest_dir/$name"
  if [[ -L "$dest" ]] && is_self_managed_link "$dest" "$src_rel"; then
    rm -f "$dest" || return 1
    echo "unlinked $name ($dest)"
  elif [[ -e "$dest" || -L "$dest" ]]; then
    echo "keep     $name: 管理外のため残しました ($dest)" >&2
  fi
}

check_one() {
  local src_rel=$1 dest_dir=$2 name=$3
  local src="$root/$src_rel" dest="$dest_dir/$name" current
  if [[ -L "$dest" ]]; then
    current=$(readlink "$dest") || return 1
    if [[ "$current" == "$src" && -e "$dest" ]]; then
      echo "ok       $name -> $src"
      return 0
    fi
    echo "mismatch $name -> $current (expected $src)" >&2
    return 1
  elif [[ -e "$dest" ]]; then
    echo "foreign  $name ($dest)" >&2
    return 1
  fi
  echo "missing  $name ($dest)" >&2
  return 1
}

# 管理対象エントリ（src_rel|dest_dir|name）
entries=(
  "bin/sao|${bin_dir}|sao"
  "opencode/commands/security-audit-orchestrator.md|${opencode_dir}/commands|security-audit-orchestrator.md"
  "opencode/commands/security-audit-orchestrator-check.md|${opencode_dir}/commands|security-audit-orchestrator-check.md"
  "opencode/commands/security-audit-orchestrator-update.md|${opencode_dir}/commands|security-audit-orchestrator-update.md"
)
if [[ -f "$root/opencode/agents/security-audit-orchestrator.md" ]]; then
  entries+=("opencode/agents/security-audit-orchestrator.md|${opencode_dir}/agents|security-audit-orchestrator.md")
fi

status=0
# 通常導入ではリンク変更・退避の前に upstream 同期を完了させ、失敗時に既存リンク構成を壊さない
if [[ $mode == install ]] && $sync_upstream; then
  bash "$root/scripts/sync-upstream.sh" || exit 1
fi

for entry in "${entries[@]}"; do
  IFS='|' read -r src_rel dest_dir name <<<"$entry"
  case "$mode" in
    install) link_one "$src_rel" "$dest_dir" "$name" || status=1 ;;
    unlink)  unlink_one "$src_rel" "$dest_dir" "$name" || status=1 ;;
    check)   check_one "$src_rel" "$dest_dir" "$name" || status=1 ;;
  esac
done

if [[ $mode == check ]] && $sync_upstream; then
  bash "$root/scripts/sync-upstream.sh" --check || status=1
fi

if [[ $mode == install && $status -eq 0 ]]; then
  if ! command -v sao >/dev/null 2>&1; then
    echo >&2
    echo "注意: $bin_dir が PATH に含まれていません。~/.zshenv 等に以下を追加してください:" >&2
    echo "  export PATH=\"${bin_dir}:\$PATH\"" >&2
  fi
fi

exit "$status"
