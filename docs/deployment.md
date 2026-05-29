# BugHunter 部署与扫描指南

## 一、环境准备

### 硬件要求

| 资源 | 最低 | 推荐 |
|------|------|------|
| CPU | 4 核 | 8 核+ |
| 内存 | 16 GB | 32 GB+ |
| 磁盘 | 50 GB | 200 GB+（存放 VM 镜像） |
| KVM | 必须 | `/dev/kvm` 可用 |

检查 KVM：

```bash
ls -la /dev/kvm
# 如果不存在，需要在 BIOS 中开启 VT-x/AMD-V
```

### 软件要求

- Linux（推荐 Ubuntu 22.04 / Debian 12）
- Docker 24+ 和 Docker Compose v2
- Go 1.21+（编译 syzkaller 用）
- Git

## 二、安装 syzkaller

syzkaller 是 Google 开源的内核 Fuzz 工具，BugHunter 用它来对 Linux/macOS 内核进行自动化测试。

```bash
# 1. 安装 Go（如果没有）
wget https://go.dev/dl/go1.22.5.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.22.5.linux-amd64.tar.gz
export PATH=$PATH:/usr/local/go/bin

# 2. 编译 syzkaller
git clone https://github.com/google/syzkaller.git
cd syzkaller
make

# 3. 移动到安装目录
sudo mkdir -p /opt/syzkaller
sudo cp -r bin/ /opt/syzkaller/

# 4. 验证
/opt/syzkaller/bin/syz-manager --help
```

如果安装到其他目录，启动时设置环境变量：

```bash
export SYZKALLER_PATH=/home/user/syzkaller
```

## 三、准备目标 OS 镜像

### openEuler

```bash
# 下载官方 qcow2 镜像
wget https://repo.openeuler.org/openEuler-24.03-LTS/virtual_machine_img/x86_64/openEuler-24.03-LTS-x86_64.qcow2

# 放到镜像目录
sudo mkdir -p /var/lib/bughunter/images
sudo mv openEuler-24.03-LTS-x86_64.qcow2 /var/lib/bughunter/images/
```

### 通用 Linux

使用 syzkaller 自带的镜像创建脚本：

```bash
# 创建最小 Debian 镜像（含 SSH、内核符号）
curl https://raw.githubusercontent.com/google/syzkaller/master/tools/create-image.sh -o create-image.sh
chmod +x create-image.sh
./create-image.sh -d bullseye

# 生成 stretch.img，放到镜像目录
sudo mv stretch.img /var/lib/bughunter/images/linux-generic.qcow2
```

### Windows

需要自行准备：
1. Windows ISO 安装到 qcow2 磁盘
2. 安装 virtio 驱动
3. 启用 SSH 或串口控制台

```bash
# 创建 qcow2 磁盘
qemu-img create -f qcow2 /var/lib/bughunter/images/windows-10.qcow2 40G

# 安装（需要图形界面或 VNC）
qemu-system-x86_64 -m 4096 -smp 4 -enable-kvm \
  -drive file=/var/lib/bughunter/images/windows-10.qcow2 \
  -cdrom /path/to/windows.iso
```

## 四、配置 LLM

LLM 用于对崩溃进行智能分类（判断是否为真实漏洞、可利用性评分）。

### 使用 OpenAI

```bash
export OPENAI_API_KEY=sk-your-key
export OPENAI_MODEL=gpt-4o
```

### 使用兼容接口（如 MiMo、Deepseek 等）

```bash
export OPENAI_API_KEY=your-key
export OPENAI_BASE_URL=https://your-api-endpoint/v1
export OPENAI_MODEL=your-model-name
```

> 只要接口兼容 OpenAI `/v1/chat/completions` 格式即可。LLM 分类失败时会自动回退到启发式规则。

## 五、启动服务

```bash
cd BugHunter

# 启动全部服务
docker compose up -d

# 查看状态
docker compose ps

# 查看日志
docker compose logs -f worker
```

服务列表：

| 服务 | 端口 | 说明 |
|------|------|------|
| frontend | 5173 | Web UI |
| backend | 8000 | API 服务 |
| worker | - | Celery 任务执行 |
| postgres | 5432 | 数据库 |
| redis | 6379 | 消息队列 |
| minio | 9000/9001 | 对象存储 |

## 六、创建扫描任务

### 通过 Web UI

1. 打开 http://localhost:5173
2. 点击「任务管理」→「新建扫描任务」
3. 选择目标系统（如 openEuler 24.03 LTS）
4. 填写 VM 镜像路径
5. 选择扫描范围和时长
6. 点击「启动自动化扫描」

### 通过 API

```bash
# 创建 openEuler 内核扫描任务
curl -X POST http://localhost:8000/api/tasks \
  -H "Content-Type: application/json" \
  -d '{
    "target_os": "openeuler_24.03",
    "scopes": ["kernel_driver"],
    "duration_hours": 6,
    "vm_count": 4
  }'

# 查看任务状态
curl http://localhost:8000/api/tasks

# 查看崩溃列表
curl http://localhost:8000/api/crashes

# 查看报告
curl http://localhost:8000/api/reports
```

### 通过 WebSocket 实时监控

```javascript
const ws = new WebSocket('ws://localhost:8000/ws/live/{task_id}');
ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  if (data.type === 'crash_event') {
    console.log('New crash:', data.data);
  }
};
```

## 七、扫描流程详解

```
创建任务 (pending)
    │
    ├─ syzkaller 引擎：直接传入 image_path，syzkaller 自己管理 VM
    │   └─ 生成配置 → 启动 syz-manager → 监控崩溃目录
    │
    └─ AFL++/DynamoRIO 引擎：通过 libvirt 创建 VM → 部署 Agent → 启动 Fuzzer
        └─ Agent 轮询崩溃目录 → POST 到 Harness

任务运行中 (running)
    │
    ├─ 每 30 秒检查新崩溃
    ├─ 新崩溃 → 写入数据库 → 触发 LLM 分类
    ├─ LLM 分类为高分漏洞 → 自动创建报告草稿
    └─ WebSocket 推送实时事件

任务结束 (completed / cancelled / failed)
    │
    └─ 停止 syzkaller → 清理 VM → 更新最终统计
```

## 八、常见问题

### syzkaller 启动失败

```bash
# 检查二进制是否存在
ls /opt/syzkaller/bin/syz-manager

# 检查镜像路径
ls /var/lib/bughunter/images/

# 查看 worker 日志
docker compose logs worker | grep syzkaller
```

### KVM 不可用

```bash
# 检查 KVM 模块
lsmod | grep kvm

# 如果没有，加载模块
sudo modprobe kvm
sudo modprobe kvm_intel  # Intel CPU
sudo modprobe kvm_amd    # AMD CPU

# 确保 Docker 有权限访问
# docker-compose.yml 中已配置 devices: ["/dev/kvm:/dev/kvm"]
```

### LLM 分类不工作

```bash
# 检查 API Key 是否设置
echo $OPENAI_API_KEY

# 测试 API 连通性
curl -H "Authorization: Bearer $OPENAI_API_KEY" \
  $OPENAI_BASE_URL/models

# LLM 不可用时会自动回退到启发式规则，不影响核心功能
```

### 磁盘空间不足

VM 镜像和崩溃产物会占用大量空间：

```bash
# 查看镜像占用
du -sh /var/lib/bughunter/images/

# 清理已完成任务的产物
curl -X DELETE http://localhost:8000/api/tasks/{task_id}
```
