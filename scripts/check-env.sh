#!/usr/bin/env bash
# 本地环境自检：工具版本 + 端口占用 + Docker 状态
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "== ZhuQueScanOps 本地环境自检 =="
missing=0

check_tool() { # $1=名称 $2=命令
  if command -v "$2" >/dev/null 2>&1; then
    printf "  [OK]   %-6s %s\n" "$1" "$("$2" --version 2>&1 | grep -v 'Picked up' | head -1)"
  else
    printf "  [MISS] %-6s 未安装\n" "$1"
    missing=$((missing + 1))
  fi
}

check_tool "node" node
check_tool "npm"  npm
check_tool "java" java
check_tool "mvn"  mvn

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    printf "  [OK]   %-6s %s\n" "docker" "$(docker --version 2>&1)"
  else
    printf "  [WARN] %-6s 已安装但 daemon 未启动（请打开 Docker Desktop）\n" "docker"
  fi
else
  printf "  [opt]  %-6s 未安装（仅「Docker MySQL」方式需要）\n" "docker"
fi

echo
echo "== 端口占用检查 (3000 前端 / 8080 后端 / 3306 MySQL) =="
for p in 3000 8080 3306; do
  if lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1; then
    pid="$(lsof -nP -iTCP:"$p" -sTCP:LISTEN -t 2>/dev/null | head -1)"
    echo "  :$p 已被占用 (pid=$pid)"
  else
    echo "  :$p 空闲"
  fi
done

echo
if [ "$missing" -gt 0 ]; then
  echo "存在 $missing 项必需工具缺失，请先安装后再继续。"
  exit 1
fi
echo "环境检查通过。可运行 scripts/dev-all.sh 一键启动前后端。"