#!/usr/bin/env bash
# 启动 Java 管控面后端。
#   默认：H2 内存库（local profile，零外部依赖）
#   --mysql  ：使用 Docker MySQL 8（更贴近生产，需 Docker Desktop）
#   --rebuild：强制重新 mvn install 构建多模块
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT/backend-java"
JAR="$BACKEND_DIR/secguard-bootstrap/target/secguard-bootstrap-1.0.0.jar"
SERVER_PORT="${SERVER_PORT:-8080}"

USE_MYSQL=0
REBUILD=0
for arg in "$@"; do
  case "$arg" in
    --mysql)   USE_MYSQL=1 ;;
    --rebuild) REBUILD=1 ;;
    -h|--help) echo "用法: $0 [--mysql] [--rebuild]"; exit 0 ;;
    *) echo "未知参数: $arg"; exit 1 ;;
  esac
done

command -v java >/dev/null 2>&1 || { echo "缺少 java，请先安装 JDK 21+"; exit 1; }
command -v mvn  >/dev/null 2>&1 || { echo "缺少 mvn，请先安装 Maven 3.8+"; exit 1; }

if lsof -nP -iTCP:"$SERVER_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "[backend] 端口 $SERVER_PORT 已被占用，请先执行 scripts/stop.sh 或设置 SERVER_PORT=..."
  exit 1
fi

if [ "$REBUILD" = "1" ] || [ ! -f "$JAR" ]; then
  echo "[backend] 构建多模块（mvn install -DskipTests）..."
  ( cd "$BACKEND_DIR" && mvn -B -DskipTests install )
else
  echo "[backend] 复用已构建产物：$JAR （源码有改动请加 --rebuild）"
fi

if [ "$USE_MYSQL" = "1" ]; then
  command -v docker >/dev/null 2>&1 || { echo "缺少 docker"; exit 1; }
  docker info >/dev/null 2>&1 || { echo "Docker daemon 未启动，请打开 Docker Desktop 后重试"; exit 1; }
  echo "[backend] 启动 Docker MySQL 8（backend-java/docker-compose.yml）..."
  ( cd "$BACKEND_DIR" && docker compose up -d mysql )
  cid="$( cd "$BACKEND_DIR" && docker compose ps -q mysql )"
  echo "[backend] 等待 MySQL healthy ..."
  healthy=0
  for _ in $(seq 1 40); do
    st="$(docker inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo unknown)"
    if [ "$st" = "healthy" ]; then healthy=1; break; fi
    sleep 3
  done
  if [ "$healthy" != "1" ]; then echo "[backend] MySQL 未就绪，请检查 docker compose logs mysql"; exit 1; fi
  echo "[backend] MySQL 就绪。启动后端（默认 profile，连接 localhost:3306）..."
  export SECGUARD_MASTER_KEY="${SECGUARD_MASTER_KEY:-local-dev-32byte-master-key-0001}"
  cd "$BACKEND_DIR"
  exec java -jar "$JAR" --server.port="$SERVER_PORT"
else
  echo "[backend] 启动后端（local profile / H2 内存库） http://localhost:$SERVER_PORT ..."
  cd "$BACKEND_DIR"
  exec java -jar "$JAR" --server.port="$SERVER_PORT" --spring.profiles.active=local
fi