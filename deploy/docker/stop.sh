#!/usr/bin/env bash
# 停止 Docker 版安装包的所有容器（保留数据卷）。
set -u

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

if ! command -v docker >/dev/null 2>&1; then
  echo "缺少 docker"; exit 1
fi

echo "[docker] 停止并移除容器 ..."
docker compose down

echo
echo "如需同时清除 MySQL 数据卷（危险，会删除所有数据）："
echo "  docker compose down -v"