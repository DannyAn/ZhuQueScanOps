#!/usr/bin/env bash
# 启动方式：依赖系统 Nginx + 外部 MySQL 8 + JRE 21。
# 后端监听内部端口(BACKEND_PORT, 默认 8081)，Nginx 对外端口(NGINX_PORT, 默认 8080)。
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"
mkdir -p logs run

if [ -f config/env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./config/env
  set +a
fi

: "${DB_URL:?请在 config/env 中配置 DB_URL（外部 MySQL 8 连接串）}"
: "${DB_USERNAME:?请在 config/env 中配置 DB_USERNAME}"
: "${DB_PASSWORD:?请在 config/env 中配置 DB_PASSWORD}"
: "${SECGUARD_MASTER_KEY:?请在 config/env 中配置 SECGUARD_MASTER_KEY（32 字节以上）}"

NGINX_PORT="${NGINX_PORT:-8080}"
BACKEND_PORT="${BACKEND_PORT:-8081}"

command -v java  >/dev/null 2>&1 || { echo "缺少 java（需 JRE 21）"; exit 1; }
command -v nginx >/dev/null 2>&1 || { echo "缺少 nginx（请先安装）"; exit 1; }
command -v curl  >/dev/null 2>&1 || { echo "缺少 curl"; exit 1; }

export SERVER_PORT="$BACKEND_PORT"

if [ -f run/backend.pid ] && kill -0 "$(cat run/backend.pid)" 2>/dev/null; then
  echo "[standalone] 后端已在运行 (pid=$(cat run/backend.pid))"
else
  echo "[standalone] 启动后端 http://127.0.0.1:$BACKEND_PORT ..."
  nohup java -jar backend/secguard-governance.jar > logs/backend.log 2>&1 &
  echo $! > run/backend.pid
fi

echo "[standalone] 等待后端 /api/health 就绪 ..."
ready=0
for _ in $(seq 1 60); do
  if curl -sf "http://127.0.0.1:$BACKEND_PORT/api/health" >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$(cat run/backend.pid)" 2>/dev/null; then
    echo "[standalone] 后端启动失败，最近日志："; tail -30 logs/backend.log; exit 1
  fi
  sleep 2
done
if [ "$ready" != "1" ]; then
  echo "[standalone] 后端启动超时，最近日志："; tail -30 logs/backend.log; exit 1
fi

sed -e "s#__WEB_ROOT__#$DIR/web#g" \
    -e "s#__BACKEND_PORT__#$BACKEND_PORT#g" \
    -e "s#__NGINX_PORT__#$NGINX_PORT#g" \
    nginx/zhuquescanops.conf.template > run/nginx.conf

if [ -f run/nginx.pid ] && kill -0 "$(cat run/nginx.pid)" 2>/dev/null; then
  echo "[standalone] 重载 nginx ..."
  nginx -p "$DIR" -c "$DIR/run/nginx.conf" -s reload 2>/dev/null || true
else
  echo "[standalone] 启动 nginx http://localhost:$NGINX_PORT ..."
  nginx -p "$DIR" -c "$DIR/run/nginx.conf"
fi

echo "启动完成，浏览器访问： http://localhost:$NGINX_PORT"
echo "后端日志： $DIR/logs/backend.log    Nginx 日志： $DIR/logs/nginx-*.log"