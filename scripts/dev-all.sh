#!/usr/bin/env bash
# 一键启动：后端（后台）+ 前端（前台）。Ctrl-C 同时停止前后端。
#   透传参数给 dev-backend.sh，例如：scripts/dev-all.sh --mysql
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_PORT="${SERVER_PORT:-8080}"
LOG="$ROOT/.dev-backend.log"
BACK_PID=""

cleanup() {
  if [ -n "$BACK_PID" ] && kill -0 "$BACK_PID" 2>/dev/null; then
    echo
    echo "[dev-all] 停止后端 (pid=$BACK_PID) ..."
    kill "$BACK_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

echo "[dev-all] 后台启动后端，日志：$LOG"
bash "$ROOT/scripts/dev-backend.sh" "$@" > "$LOG" 2>&1 &
BACK_PID=$!

echo "[dev-all] 等待后端就绪 http://localhost:$SERVER_PORT/api/health ..."
ready=0
for _ in $(seq 1 90); do
  if curl -sf "http://localhost:$SERVER_PORT/api/health" >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$BACK_PID" 2>/dev/null; then
    echo "[dev-all] 后端进程已退出，最近日志："; tail -30 "$LOG"; exit 1
  fi
  sleep 2
done
if [ "$ready" != "1" ]; then
  echo "[dev-all] 后端启动超时，最近日志："; tail -30 "$LOG"; exit 1
fi

echo "[dev-all] 后端就绪，启动前端（Ctrl-C 退出并停止后端）..."
bash "$ROOT/scripts/dev-frontend.sh"