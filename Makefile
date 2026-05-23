.PHONY: help install backend frontend dev docker-up docker-down clean

help: ## 显示帮助信息
	@grep -E '^[a-zA-Z_.-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ===== 环境准备 =====
install: ## 安装所有依赖
	pip install -r backend/requirements.txt
	cd frontend && npm install

backend-install: ## 安装后端 Python 依赖
	pip install -r backend/requirements.txt

frontend-install: ## 安装前端依赖
	cd frontend && npm install

# ===== 本地开发 =====
dev-backend: ## 启动后端开发服务器
	cd backend && uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

dev-frontend: ## 启动前端开发服务器
	cd frontend && npm run dev

dev: ## 同时启动前后端（需要两个终端）
	@echo "Run 'make dev-backend' and 'make dev-frontend' in separate terminals"

# ===== Docker =====
docker-up: ## 启动所有 Docker 服务
	docker-compose up -d

docker-down: ## 停止所有 Docker 服务
	docker-compose down

docker-build: ## 重新构建 Docker 镜像
	docker-compose build

docker-logs: ## 查看 Docker 日志
	docker-compose logs -f

# ===== 数据库 =====
db-migrate: ## 运行数据库迁移
	cd backend && alembic upgrade head

db-reset: ## 重置数据库（危险操作）
	docker-compose down -v postgres
	docker-compose up -d postgres

# ===== 测试 =====
test-backend: ## 运行后端测试
	cd backend && pytest -v

test: test-backend ## 运行所有测试

# ===== 清理 =====
clean: ## 清理临时文件
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	rm -rf frontend/dist
