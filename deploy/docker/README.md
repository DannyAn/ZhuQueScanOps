# 朱雀 ScanOps 安装包（Docker）

本包使用 Docker Compose 一键拉起 **MySQL 8 + Java 后端 + 前端(Nginx)**，目标机只需安装 **Docker（含 compose 插件）**。

## 一、目录结构

```text
zhuquescanops-<version>-docker/
├── docker-compose.yml
├── backend/
│   ├── Dockerfile
│   └── secguard-governance.jar
├── web/
│   ├── Dockerfile
│   ├── nginx.conf
│   └── dist/                 # 前端静态产物
├── .env.example
├── start.sh / stop.sh
└── VERSION
```

## 二、快速开始

```bash
# 1. 准备配置（填写数据库密码、加密主密钥等）
cp .env.example .env
vi .env

# 2. 构建并启动
chmod +x start.sh stop.sh
./start.sh
```

启动后访问 **http://localhost:8080**（端口见 `.env` 的 `WEB_PORT`）。

## 三、常用命令

```bash
docker compose ps                 # 查看容器状态
docker compose logs -f backend    # 查看后端日志
docker compose logs -f web        # 查看 Nginx 日志
./stop.sh                         # 停止并移除容器（保留数据）
docker compose down -v            # 连同数据库数据卷一并删除（危险）
```

## 四、说明

- 架构：`web(Nginx) → backend(Spring Boot) → mysql(MySQL 8)`；前端静态由 Nginx 托管，`/api/` 反代到 `backend:8080`。
- 数据库表由后端 Flyway 自动创建（`V1`~`V7`），无需手动导入。
- 生产环境务必修改 `.env` 中的 `SECGUARD_MASTER_KEY`、`DB_PASSWORD` 等密钥。
- 三个容器均设置 `restart: unless-stopped`，宿主机重启后自动拉起。