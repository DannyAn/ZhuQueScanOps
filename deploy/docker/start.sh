#!/usr/bin/env bash
# 启动 Docker 版安装包：构建并拉起 MySQL + 后端 + 前端(Nginx)。
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

command -v docker >/dev/null 2>&1 || { echo "缺少 docker，请先安装 Docker / Docker Desktop"; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker daemon 未启动，请先启动 Docker Desktop"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "缺少 docker compose 插件"; exit 1; }

if [ ! -f .env ]; then
  echo "未找到 .env，请先：cp .env.example .env 并填写密钥后再启动。"
  exit 1
fi

echo "[docker] 构建并启动容器 ..."
docker compose --env-file .env up -d --build

echo
echo "[docker] 当前容器状态："
docker compose ps
echo
web_port="$(grep -E '^WEB_PORT=' .env | tail -1 | cut -d= -f2 | tr -d '\" ' || true)"
web_port="${web_port:-8080}"
echo "访问： http://localhost:$web_port    停止： ./stop.sh"