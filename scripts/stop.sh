#!/usr/bin/env bash
# 停止本地开发服务：前端 3000、后端 8080。
#   scripts/stop.sh           仅停止前后端进程
#   scripts/stop.sh --mysql   额外停止 Docker MySQL 容器
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WPORT="${PORT:-3000}"
BPORT="${SERVER_PORT:-8080}"
stopped=0

for p in "$WPORT" "$BPORT"; do
  pids="$(lsof -nP -iTCP:"$p" -sTCP:LISTEN -t 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    echo "停止端口 $p (pid: $pids)"
    kill $pids 2>/dev/null || true
    stopped=1
  fi
done

if [ "$stopped" = "0" ]; then
  echo "未发现占用 $WPORT/$BPORT 的进程。"
fi

if [ "${1:-}" = "--mysql" ]; then
  echo "停止 Docker MySQL ..."
  ( cd "$ROOT/backend-java" && docker compose stop mysql ) || true
fi

echo "完成。"