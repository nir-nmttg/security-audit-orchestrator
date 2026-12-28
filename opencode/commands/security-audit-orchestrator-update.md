---
description: security-audit-orchestrator を最新版へ fast-forward 更新し、submodule 同期・再リンク・診断を実行する
agent: security-audit-orchestrator
model: ollama/muse-glimmer-1.5:latest#high
---

以下の手順で `security-audit-orchestrator` を安全に更新してください。

1. `sao doctor --json` で `repo_root` を確認する。
2. `bash "<repo_root>/scripts/update-skills.sh"` を実行する。
3. 更新結果（取り込んだコミット、リンク変更、診断結果、注意事項）を日本語で簡潔に報告する。
4. 実行中の監査ジョブや未コミット変更等で更新が見送られた場合は、理由と対処方法をそのまま伝える。
