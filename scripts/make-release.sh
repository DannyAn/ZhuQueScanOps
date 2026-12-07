#!/usr/bin/env bash
# 制作朱雀 ScanOps 软件发布包。
#
# 用法:
#   scripts/make-release.sh [--mode standalone|docker|both] [--version X.Y.Z] [--skip-build]
#
#   --mode        生成哪种安装包，默认 both
#   --version     版本号，默认读取 package.json 的 version
#   --skip-build  跳过前端/后端构建，复用已有 dist/ 与后端 jar
#
# 产物输出到 release/ 目录（含 .tar.gz 与 .sha256 校验文件）。
#
#   standalone 包：依赖系统 Nginx + 外部 MySQL 8 + JRE 21（包内含前端 dist、后端 jar、nginx 配置、启停脚本）
#   docker 包    ：依赖 Docker（compose 一键拉起 MySQL + 后端 + 前端 Nginx）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TPL="$ROOT/deploy"
OUT="$ROOT/release"
JAR_SRC="$ROOT/backend-java/secguard-bootstrap/target/secguard-bootstrap-1.0.0.jar"
DIST_SRC="$ROOT/dist"

MODE="both"
VERSION=""
SKIP_BUILD=0

usage() {
  grep -E '^#( |$)' "$0" | sed -e 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)       MODE="${2:-}"; shift 2 ;;
    --mode=*)     MODE="${1#*=}"; shift ;;
    --version)    VERSION="${2:-}"; shift 2 ;;
    --version=*)  VERSION="${1#*=}"; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "未知参数: $1 (使用 --help 查看用法)"; exit 1 ;;
  esac
done

case "$MODE" in
  standalone|docker|both) ;;
  *) echo "--mode 必须是 standalone|docker|both"; exit 1 ;;
esac

if [ -z "$VERSION" ]; then
  VERSION="$(node -p "require('$ROOT/package.json').version" 2>/dev/null || echo 0.0.0)"
fi

hash_file() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi
}

# ---------- 构建 ----------
if [ "$SKIP_BUILD" = "1" ]; then
  echo "== 跳过构建（--skip-build），复用已有产物 =="
else
  echo "== [1/2] 构建前端 (npm run build) =="
  ( cd "$ROOT" && npm run build )
  echo "== [2/2] 构建后端 (mvn package) =="
  ( cd "$ROOT/backend-java" && mvn -B -DskipTests package )
fi

[ -f "$JAR_SRC" ] || { echo "未找到后端 jar: $JAR_SRC（先构建或去掉 --skip-build）"; exit 1; }
[ -d "$DIST_SRC" ] || { echo "未找到前端 dist: $DIST_SRC（先构建或去掉 --skip-build）"; exit 1; }

mkdir -p "$OUT"

# ---------- standalone 包 ----------
pack_standalone() {
  local name="zhuquescanops-${VERSION}-standalone"
  local dir="$OUT/$name"
  echo "== 组装 $name =="
  rm -rf "$dir"
  mkdir -p "$dir/backend" "$dir/nginx" "$dir/config" "$dir/web" "$dir/logs" "$dir/run"
  cp "$JAR_SRC" "$dir/backend/secguard-governance.jar"
  cp -R "$DIST_SRC"/. "$dir/web/"
  cp "$TPL/standalone/nginx.conf.template" "$dir/nginx/zhuquescanops.conf.template"
  cp "$TPL/standalone/start.sh" "$dir/start.sh"
  cp "$TPL/standalone/stop.sh" "$dir/stop.sh"
  cp "$TPL/standalone/README.md" "$dir/README.md"
  cp "$TPL/standalone/env.example" "$dir/config/env.example"
  printf "%s\n" "$VERSION" > "$dir/VERSION"
  chmod +x "$dir/start.sh" "$dir/stop.sh"
  tar -czf "$OUT/$name.tar.gz" -C "$OUT" "$name"
  hash_file "$OUT/$name.tar.gz" > "$OUT/$name.tar.gz.sha256"
  echo "  -> $OUT/$name.tar.gz"
}

# ---------- docker 包 ----------
pack_docker() {
  local name="zhuquescanops-${VERSION}-docker"
  local dir="$OUT/$name"
  echo "== 组装 $name =="
  rm -rf "$dir"
  mkdir -p "$dir/backend" "$dir/web/dist"
  cp "$TPL/docker/docker-compose.yml" "$dir/docker-compose.yml"
  cp "$TPL/docker/backend.Dockerfile" "$dir/backend/Dockerfile"
  cp "$JAR_SRC" "$dir/backend/secguard-governance.jar"
  cp "$TPL/docker/web.Dockerfile" "$dir/web/Dockerfile"
  cp "$TPL/docker/nginx.conf" "$dir/web/nginx.conf"
  cp -R "$DIST_SRC"/. "$dir/web/dist/"
  cp "$TPL/docker/start.sh" "$dir/start.sh"
  cp "$TPL/docker/stop.sh" "$dir/stop.sh"
  cp "$TPL/docker/README.md" "$dir/README.md"
  cp "$TPL/docker/env.example" "$dir/.env.example"
  printf "%s\n" "$VERSION" > "$dir/VERSION"
  chmod +x "$dir/start.sh" "$dir/stop.sh"
  tar -czf "$OUT/$name.tar.gz" -C "$OUT" "$name"
  hash_file "$OUT/$name.tar.gz" > "$OUT/$name.tar.gz.sha256"
  echo "  -> $OUT/$name.tar.gz"
}

echo
case "$MODE" in
  standalone) pack_standalone ;;
  docker)     pack_docker ;;
  both)       pack_standalone; pack_docker ;;
esac

echo
echo "== 发布包生成完成（版本 ${VERSION}）=="
ls -1sh "$OUT"/*.tar.gz 2>/dev/null || true
echo "位置： $OUT"