# 朱雀 ScanOps 安装包（Standalone：系统 Nginx + Java 后端 + 外部 MySQL）

本包不含 Docker，直接在目标机上运行，依赖目标机预装：**JRE 21、Nginx、MySQL 8.0+**。

## 一、目录结构

```text
zhuquescanops-<version>-standalone/
├── backend/secguard-governance.jar      # Spring Boot 后端
├── web/                                 # 前端静态产物（dist）
├── nginx/zhuquescanops.conf.template    # Nginx 站点配置模板
├── config/env.example                   # 环境变量样例
├── start.sh / stop.sh                   # 启停脚本
├── logs/  run/                          # 运行时生成（日志 / nginx.pid / 生成的 conf）
└── VERSION
```

## 二、前置准备

1. 安装 **JRE 21**、**Nginx**、**MySQL 8.0+**。
2. 创建数据库（字符集 utf8mb4）：

   ```sql
   CREATE DATABASE secguard_governance CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   CREATE USER 'secguard'@'%' IDENTIFIED BY 'change-me';
   GRANT ALL PRIVILEGES ON secguard_governance.* TO 'secguard'@'%';
   FLUSH PRIVILEGES;
   ```

   > 后端启动时通过 Flyway 自动建表（`V1`~`V7`），无需手动导入。

3. 复制并修改配置：

   ```bash
   cp config/env.example config/env
   vi config/env        # 填写 DB_URL/DB_USERNAME/DB_PASSWORD/SECGUARD_MASTER_KEY 等
   ```

## 三、启动与访问

```bash
chmod +x start.sh stop.sh
./start.sh
```

启动完成后浏览器访问 **http://<服务器IP>:8080**（端口见 `config/env` 的 `NGINX_PORT`）。

- 健康检查：`curl http://127.0.0.1:8081/api/health`（后端内部端口）
- 后端日志：`logs/backend.log`
- Nginx 日志：`logs/nginx-error.log`、`logs/nginx-access.log`

## 四、停止

```bash
./stop.sh
```

## 五、说明

- Nginx 以非特权端口（默认 8080）运行，无需 root；前端静态由 Nginx 托管，`/api/` 反向代理到本地后端。
- 生产环境请务必修改 `SECGUARD_MASTER_KEY`、`SECGUARD_SESSION_SECRET` 等密钥，且不要提交到 Git。
- 若需要企业 SSO，请设置 `SECGUARD_SSO_ENABLED=true` 并补齐后端 SSO 相关环境变量。