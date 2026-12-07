#!/usr/bin/env bash
# 启动前端 Vite 开发服务器，并把 /api 代理到 Java 后端。
#   PORT       前端端口，默认 3000
#   VITE_API_PROXY_TARGET 后端地址，默认 http://localhost:8080
#   --install  强制重新安装前端依赖
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT:-3000}"
TARGET="${VITE_API_PROXY_TARGET:-http://localhost:8080}"

INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=1 ;;
    -h|--help) echo "用法: $0 [--install]"; exit 0 ;;
  esac
done

command -v npm >/dev/null 2>&1 || { echo "缺少 npm"; exit 1; }

cd "$ROOT"
if [ "$INSTALL" = "1" ] || [ ! -d node_modules ]; then
  echo "[frontend] 安装依赖（npm install --legacy-peer-deps）..."
  npm install --legacy-peer-deps
fi

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "[frontend] 端口 $PORT 已被占用，请先执行 scripts/stop.sh 或设置 PORT=..."
  exit 1
fi

echo "[frontend] 启动 Vite  http://localhost:$PORT   (/api -> $TARGET)"
exec env VITE_API_PROXY_TARGET="$TARGET" npx vite --port "$PORT"