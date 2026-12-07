#!/usr/bin/env bash
# 停止 standalone 包启动的后端与 Nginx。
set -u

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

if [ -f run/nginx.pid ] && kill -0 "$(cat run/nginx.pid)" 2>/dev/null; then
  echo "[standalone] 停止 nginx ..."
  nginx -p "$DIR" -c "$DIR/run/nginx.conf" -s quit 2>/dev/null || kill "$(cat run/nginx.pid)" 2>/dev/null || true
  rm -f run/nginx.pid
fi

if [ -f run/backend.pid ]; then
  pid="$(cat run/backend.pid)"
  if kill -0 "$pid" 2>/dev/null; then
    echo "[standalone] 停止后端 pid=$pid ..."
    kill "$pid" 2>/dev/null || true
  fi
  rm -f run/backend.pid
fi

echo "已停止。"