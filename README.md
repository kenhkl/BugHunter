# BugHunter - 操作系统 AI 辅助漏洞挖掘平台

BugHunter 是一个端到端的操作系统内核漏洞挖掘平台，集成 Fuzz 测试、崩溃收集、LLM 智能分类和报告生成。

## 架构

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│   Frontend   │────▶│   Backend    │────▶│   Celery     │
│  React/Vite  │◀────│   FastAPI    │◀────│   Worker     │
└─────────────┘     └──────┬───────┘     └──────┬───────┘
                           │                     │
                    ┌──────┴───────┐     ┌───────┴──────┐
                    │  PostgreSQL  │     │  syzkaller   │
                    │  (TimescaleDB)│     │  AFL++       │
                    │  Redis       │     │  DynamoRIO   │
                    │  MinIO       │     └───────┬──────┘
                    └──────────────┘             │
                                          ┌─────┴──────┐
                                          │  QEMU VMs  │
                                          │  (目标 OS)  │
                                          └────────────┘
```

**数据流**: 创建任务 → 选择 Fuzz 引擎 → 启动 VM 扫描 → 收集崩溃 → LLM 分类 → 生成报告

## 支持的操作系统

| 系统 | 预置 ID | 引擎 |
|------|---------|------|
| Linux 5.15/6.1/6.6 | linux_5.15, linux_6.1, linux_6.6 | syzkaller |
| openEuler 22.03/24.03 | openeuler_22.03, openeuler_24.03 | syzkaller |
| Windows 10/11/Server 2022 | windows_10, windows_11, windows_server_2022 | dynamorio |
| macOS 14/15 | macos_14, macos_15 | syzkaller |
| 任意自定义 OS | 自定义名称 | 自动选择 |

## 快速开始

### 环境要求

- Linux 主机（推荐 Ubuntu 22.04+）
- KVM 支持（`/dev/kvm` 可用）
- Docker + Docker Compose
- 至少 16GB RAM，4 核 CPU

### 1. 克隆项目

```bash
git clone <repo-url> BugHunter
cd BugHunter
```

### 2. 安装 syzkaller

```bash
# 需要 Go 1.21+
git clone https://github.com/google/syzkaller.git /opt/syzkaller
cd /opt/syzkaller
make

# 验证
ls /opt/syzkaller/bin/syz-manager
```

> 如果放在其他目录，设置环境变量 `SYZKALLER_PATH=/your/path`。

### 3. 准备目标 OS 镜像

以 openEuler 为例：

```bash
# 下载 qcow2 镜像
wget https://repo.openeuler.org/openEuler-24.03-LTS/virtual_machine_img/x86_64/openEuler-24.03-LTS-x86_64.qcow2

# 放到镜像目录
sudo mkdir -p /var/lib/bughunter/images
sudo mv openEuler-24.03-LTS-x86_64.qcow2 /var/lib/bughunter/images/
```

其他镜像来源：
- **Linux 内核**: 自行编译内核 + 构建 rootfs，或使用 [syzkaller 提供的镜像](https://github.com/google/syzkaller/tree/master/tools/create-image.sh)
- **Windows**: 需要自行准备 qcow2 镜像 + virtio 驱动
- **macOS**: 参考 [OSX-KVM](https://github.com/notAperson535/OSX-KVM)

### 4. 配置环境变量

创建 `backend/.env` 文件：

```bash
# 数据库
DATABASE_URL=postgresql+asyncpg://bughunter:bughunter@postgres:5432/bughunter
DATABASE_URL_SYNC=postgresql+psycopg2://bughunter:bughunter@postgres:5432/bughunter

# Redis
REDIS_URL=redis://redis:6379/0
CELERY_BROKER_URL=redis://redis:6379/1
CELERY_RESULT_BACKEND=redis://redis:6379/2

# LLM（用于崩溃智能分类）
OPENAI_API_KEY=your-api-key
OPENAI_BASE_URL=https://api.openai.com/v1  # 或其他兼容接口
OPENAI_MODEL=gpt-4o

# Fuzzing
SYZKALLER_PATH=/opt/syzkaller
VM_BASE_IMAGE_DIR=/var/lib/bughunter/images

# MinIO（对象存储）
MINIO_ENDPOINT=minio:9000
MINIO_ACCESS_KEY=minioadmin
MINIO_SECRET_KEY=minioadmin
```

### 5. 启动服务

```bash
docker compose up -d
```

启动后访问：
- **前端**: http://localhost:5173
- **API**: http://localhost:8000
- **API 文档**: http://localhost:8000/docs
- **MinIO 控制台**: http://localhost:9001

### 6. 创建扫描任务

通过前端 UI 或 API：

```bash
curl -X POST http://localhost:8000/api/tasks \
  -H "Content-Type: application/json" \
  -d '{
    "target_os": "openeuler_24.03",
    "scopes": ["kernel_driver"],
    "duration_hours": 6,
    "vm_count": 4
  }'
```

## 项目结构

```
BugHunter/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI 路由
│   │   ├── core/           # 核心模块（config, database, harness, os_registry）
│   │   ├── crash/          # 崩溃收集、聚类、LLM 分类
│   │   ├── fuzz/           # Fuzz 引擎（syzkaller, AFL++, DynamoRIO）
│   │   ├── models/         # SQLAlchemy 数据模型
│   │   ├── report/         # 报告生成
│   │   ├── schemas/        # Pydantic Schema
│   │   └── vm/             # VM 管理（libvirt/QEMU）
│   ├── tests/
│   ├── Dockerfile
│   └── Dockerfile.worker
├── frontend/
│   ├── src/
│   │   ├── components/     # UI 组件
│   │   ├── lib/            # API 客户端
│   │   └── pages/          # 页面
│   └── Dockerfile
├── agent/                  # VM 内崩溃收集 Agent
├── docs/                   # 文档
├── scripts/                # 辅助脚本
└── docker-compose.yml
```

## 核心模块

| 模块 | 说明 |
|------|------|
| `os_registry.py` | OS 预置配置管理，自动选择 Fuzz 引擎 |
| `harness.py` | 任务调度中心，编排 VM 创建、引擎启动、崩溃上报 |
| `syzkaller.py` | syzkaller 配置生成与进程管理 |
| `collector.py` | 内核崩溃日志解析（KASAN/BUG/panic） |
| `triage.py` | LLM 崩溃分类器（支持 OpenAI 兼容 API） |
| `cluster.py` | 栈哈希去重聚类 |

## Fuzz 引擎选择规则

| 扫描范围 | Linux | Windows | macOS |
|----------|-------|---------|-------|
| 内核驱动 (kernel_driver) | syzkaller | syzkaller | syzkaller |
| 网络协议栈 (network_stack) | syzkaller | syzkaller | syzkaller |
| 文件系统 (file_system) | syzkaller | syzkaller | syzkaller |
| 系统服务 (system_service) | AFL++ | DynamoRIO | AFL++ |

## 测试

```bash
# 运行所有测试（165 个）
python3 -m pytest backend/tests/ -v

# 只运行集成测试
python3 -m pytest backend/tests/test_integration.py -v

# 只运行单元测试
python3 -m pytest backend/tests/test_e2e.py -v
```

## 配置参考

所有配置项通过环境变量或 `backend/.env` 文件设置，详见 `backend/app/core/config.py`。

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `DATABASE_URL` | postgresql+asyncpg://... | 异步数据库连接 |
| `CELERY_BROKER_URL` | redis://localhost:6379/1 | Celery 消息队列 |
| `OPENAI_API_KEY` | (空) | LLM API Key |
| `OPENAI_BASE_URL` | (空) | 自定义 LLM 端点 |
| `OPENAI_MODEL` | gpt-4o | LLM 模型名称 |
| `SYZKALLER_PATH` | /opt/syzkaller | syzkaller 安装路径 |
| `VM_BASE_IMAGE_DIR` | /var/lib/bughunter/images | VM 镜像存储目录 |
| `FUZZ_VM_POOL_SIZE` | 4 | 最大并发 VM 数 |
| `LIBVIRT_URI` | qemu:///system | libvirt 连接地址 |

## API 文档

启动后访问 http://localhost:8000/docs 查看 Swagger UI。

核心端点：

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | /api/tasks | 创建扫描任务 |
| GET | /api/tasks | 任务列表 |
| POST | /api/tasks/{id}/stop | 停止任务 |
| GET | /api/crashes | 崩溃列表 |
| POST | /api/crashes/classify | 人工分类崩溃 |
| GET | /api/reports | 报告列表 |
| GET | /api/stats | 全局统计 |
| GET | /api/tasks/os/presets | OS 预置列表 |
| POST | /api/tasks/os/register | 注册自定义 OS |
| GET | /ws/live/{task_id} | WebSocket 实时推送 |

## 许可证

TODO
