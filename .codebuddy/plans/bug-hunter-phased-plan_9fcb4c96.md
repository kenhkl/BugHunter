---
name: bug-hunter-phased-plan
overview: 为 BugHunter 操作系统 AI 辅助漏洞挖掘工具制定三个阶段的技术方案，包括：MVP 阶段的 Linux 内核 fuzzing 管道、增强阶段的多维分析能力、以及闭源系统攻坚阶段。
design:
  architecture:
    framework: react
    component: shadcn
  styleKeywords:
    - Cyberpunk 暗色主题
    - 玻璃态卡片
    - 霓虹色强调
    - 科技感数据可视化
    - 微光效动画
  fontSystem:
    fontFamily: Inter
    heading:
      size: 28px
      weight: 700
    subheading:
      size: 18px
      weight: 600
    body:
      size: 14px
      weight: 400
  colorSystem:
    primary:
      - "#0EA5E9"
      - "#0284C7"
      - "#38BDF8"
    background:
      - "#0F172A"
      - "#1E293B"
      - "#334155"
    text:
      - "#F1F5F9"
      - "#94A3B8"
      - "#64748B"
    functional:
      - "#22C55E"
      - "#F97316"
      - "#EF4444"
      - "#8B5CF6"
todos:
  - id: phase1-scaffold
    content: Phase 1 项目脚手架：初始化 Python FastAPI 后端、React 前端、Docker Compose 编排、PostgreSQL/MinIO/Redis 基础设施
    status: completed
  - id: phase1-harness-vm
    content: Phase 1 Harness 调度中心与 VM 管理：实现 Celery 任务队列、libvirt VM 生命周期管理(创建/快照/恢复/销毁)、VM 内 Agent 部署
    status: completed
    dependencies:
      - phase1-scaffold
  - id: phase1-fuzz
    content: Phase 1 Fuzz 引擎集成：封装 syzkaller 管理接口(启动/停止/状态查询)、崩溃收集器、栈哈希聚类去重引擎
    status: completed
    dependencies:
      - phase1-harness-vm
  - id: phase1-llm-pipeline
    content: Phase 1 LLM 分析管线：实现崩溃 LLM 分类器(可利用性判定)、根因推导、可利用性评分、报告草稿自动生成
    status: completed
    dependencies:
      - phase1-fuzz
  - id: phase1-frontend
    content: Phase 1 前端 Dashboard：实现主仪表盘(统计卡片/实时崩溃流/任务状态)、任务管理页、崩溃卡片列表与分类确认交互、WebSocket 实时推送
    status: completed
    dependencies:
      - phase1-fuzz
      - phase1-llm-pipeline
  - id: phase1-e2e
    content: Phase 1 端到端验证：搭建 Linux 内核测试靶场(LAVA-M + CVE 复现环境)，跑通"选择目标→自动 Fuzz→崩溃聚类→LLM 分析→人工确认→导出报告"全流程
    status: completed
    dependencies:
      - phase1-frontend
  - id: phase2-binary-instrument
    content: Phase 2 二进制插桩与 Windows 用户态：集成 DynamoRIO 动态插桩框架，实现 Windows PE 程序覆盖率引导 Fuzz，LLM 辅助协议格式逆向生成结构化输入模板
    status: completed
    dependencies:
      - phase1-e2e
  - id: phase2-rag-diff
    content: Phase 2 RAG 知识库与差分测试：搭建 Milvus 向量数据库、CVE/Exploit-DB 数据爬取与向量化、差分测试模块(跨 OS 版本行为对比)
    status: completed
    dependencies:
      - phase2-binary-instrument
  - id: phase3-symbolic-reverse
    content: Phase 3 符号执行与二进制逆向：集成 angr 符号执行引擎、Ghidra Headless 反编译管线、闭源崩溃的根因分析增强
    status: completed
    dependencies:
      - phase2-rag-diff
  - id: phase3-kernel-close
    content: Phase 3 闭源内核攻坚：扩展 syzkaller 支持 Windows/macOS 内核 Fuzz(基于 Intel PT 二进制追踪)、崩溃 POC 自动生成(触发级)、多架构 ARM64 支持
    status: completed
    dependencies:
      - phase3-symbolic-reverse
---

## 项目概述

BugHunter 是一个 AI 辅助的操作系统漏洞挖掘平台，核心目标是实现"黑盒为主、白盒为辅"的全自动漏洞发现、分析与报告生成能力。

## 核心功能

- **全自动模糊测试**：集成 syzkaller / AFL++ 对操作系统内核及用户态程序进行持续 Fuzz
- **崩溃智能聚类**：基于栈哈希去重 + LLM 分类器，自动筛选可被利用的疑似漏洞
- **AI 辅助分析**：RAG 检索历史漏洞上下文 + LLM 根因推导 + 可利用性评分 + 自动生成报告草稿
- **轻量人工确认面板**：Web 界面提供崩溃卡片浏览、漏洞分类确认（点击按钮）、评分微调、一键导出最终报告
- **VM 全生命周期管理**：自动创建/快照/恢复/销毁测试虚拟机，无需人工操作

## 分阶段策略

- **Phase 1(MVP)**：聚焦 Linux 内核 + syzkaller，跑通"Fuzz → 聚类 → LLM 分析 → 报告"全流程
- **Phase 2(增强)**：二进制插桩(DynamoRIO) + Windows 用户态 Fuzz + RAG 知识库 + 差分测试
- **Phase 3(攻坚)**：符号执行(Angr) + 二进制逆向(Ghidra) + Windows/macOS 内核漏洞挖掘

## 技术栈选型

| 层级 | 技术 | 选型理由 |
| --- | --- | --- |
| 后端框架 | Python 3.12 + FastAPI | 异步高性能、安全生态丰富、与 Fuzz 工具链天然亲和 |
| 任务队列 | Celery + Redis | 长时间运行的 Fuzz 任务需要异步调度 |
| 数据库 | PostgreSQL + TimescaleDB | 结构化崩溃数据 + 时序 metrics 存储 |
| 对象存储 | MinIO | 崩溃样本、VM 快照、报告附件等二进制大对象 |
| 前端 | React 18 + TypeScript + shadcn/ui | 类型安全、组件化、对安全工具 dashboard 友好 |
| 容器编排 | Docker + docker-compose | 服务化部署，模块间隔离 |
| VM 管理 | libvirt + QEMU/KVM | 标准化的虚拟机生命周期管理 |
| 模糊引擎 | syzkaller / AFL++ | 业界最成熟的内核 + 用户态 fuzz 工具 |
| LLM 接入 | OpenAI API / Anthropic API + 本地 vLLM(Qwen2-72B) | 云端主力模型 + 本地隐私场景 |
| 向量数据库 | Milvus (Phase 2) | RAG 知识库的高性能语义检索 |
| 二进制插桩 | DynamoRIO (Phase 2) | 跨平台(x86_64/ARM64)动态二进制插桩 |
| 符号执行 | angr (Phase 3) | Python 原生、社区活跃的二进制分析框架 |
| 反编译 | Ghidra Headless (Phase 3) | NSA 开源、支持多架构的反编译器 |


## 系统架构

```mermaid
graph TB
    subgraph Frontend["前端层 (React + shadcn/ui)"]
        WEB[Web Dashboard]
        CRASH_CARD[崩溃卡片面板]
        REPORT_VIEW[报告预览/确认]
        TASK_CTRL[任务控制面板]
    end

    subgraph Gateway["API 网关层 (FastAPI)"]
        REST[REST API]
        WS[WebSocket 实时推送]
    end

    subgraph Core["核心服务层"]
        HARNESS[Harness 调度中心]
        TASK_QUEUE[Celery 任务队列]
        CRASH_CLUSTER[崩溃聚类引擎]
        LLM_ANALYZER[LLM 分析管线]
        REPORT_GEN[报告生成器]
    end

    subgraph Fuzz["Fuzz 引擎层"]
        SYZKALLER[syzkaller 管理]
        AFLPP[AFL++ 管理]
        SEED_MUTATOR[LLM 种子模板生成]
    end

    subgraph VM["虚拟机层 (libvirt/QEMU)"]
        VM_POOL[VM 池管理]
        SNAPSHOT[快照/恢复]
        AGENT[Agent 守护进程]
    end

    subgraph Storage["存储层"]
        PG[(PostgreSQL)]
        MINIO[(MinIO)]
        REDIS[(Redis)]
    end

    WEB --> REST
    WEB --> WS
    REST --> HARNESS
    HARNESS --> TASK_QUEUE
    TASK_QUEUE --> SYZKALLER
    TASK_QUEUE --> AFLPP
    TASK_QUEUE --> SEED_MUTATOR
    SYZKALLER --> AGENT
    AFLPP --> AGENT
    AGENT --> VM_POOL
    VM_POOL --> SNAPSHOT
    AGENT -->|崩溃上报| CRASH_CLUSTER
    CRASH_CLUSTER --> LLM_ANALYZER
    LLM_ANALYZER --> REPORT_GEN
    REPORT_GEN -->|推送结果| WS
    HARNESS --> PG
    CRASH_CLUSTER --> MINIO
    HARNESS --> REDIS
```

## 数据流

```
用户选择目标 [OS类型/范围/时长] 
  → Harness 创建 Fuzz 任务 → Celery Worker 启动 syzkaller 
  → VM 内 Agent 收集覆盖率 + 崩溃 → 栈哈希聚类去重 
  → LLM 分类器判定可利用性 → 可疑崩溃入 MinIO 
  → LLM 根因分析 + RAG 检索 → 生成报告草稿 
  → WebSocket 推送到前端 → 人工确认/微调 → 导出最终报告
```

## 核心目录结构

```
BugHunter/
├── backend/
│   ├── app/
│   │   ├── api/                    # FastAPI 路由
│   │   │   ├── tasks.py           # [NEW] 任务管理接口
│   │   │   ├── crashes.py         # [NEW] 崩溃查询/分类接口
│   │   │   ├── reports.py         # [NEW] 报告生成/确认接口
│   │   │   └── ws.py              # [NEW] WebSocket 实时推送
│   │   ├── core/
│   │   │   ├── config.py          # [NEW] 全局配置管理
│   │   │   ├── harness.py         # [NEW] Harness 调度中心
│   │   │   └── security.py        # [NEW] 鉴权与安全
│   │   ├── fuzz/
│   │   │   ├── syzkaller.py       # [NEW] syzkaller 封装
│   │   │   ├── aflpp.py           # [NEW] AFL++ 封装 (Phase 2)
│   │   │   └── seed_mutator.py    # [NEW] LLM 种子模板生成
│   │   ├── crash/
│   │   │   ├── collector.py       # [NEW] 崩溃收集器
│   │   │   ├── cluster.py         # [NEW] 栈哈希聚类引擎
│   │   │   └── triage.py          # [NEW] LLM 崩溃分类器
│   │   ├── analysis/
│   │   │   ├── llm_pipeline.py    # [NEW] LLM 分析管线
│   │   │   ├── exploit_eval.py    # [NEW] 可利用性评估
│   │   │   ├── rag.py             # [NEW] RAG 检索 (Phase 2)
│   │   │   └── root_cause.py      # [NEW] 根因推导
│   │   ├── report/
│   │   │   └── generator.py       # [NEW] 报告生成器
│   │   ├── vm/
│   │   │   ├── manager.py         # [NEW] libvirt VM 管理
│   │   │   ├── snapshot.py        # [NEW] 快照/恢复管理
│   │   │   └── agent.py           # [NEW] VM 内 Agent
│   │   ├── models/                # SQLAlchemy 数据模型
│   │   │   ├── task.py            # [NEW] 任务模型
│   │   │   ├── crash.py           # [NEW] 崩溃模型
│   │   │   └── report.py          # [NEW] 报告模型
│   │   └── schemas/               # Pydantic 请求/响应模型
│   │       ├── task.py            # [NEW]
│   │       ├── crash.py           # [NEW]
│   │       └── report.py          # [NEW]
│   ├── tests/                     # 单元测试
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── CrashCard.tsx       # [NEW] 崩溃卡片组件
│   │   │   ├── CrashList.tsx       # [NEW] 崩溃列表
│   │   │   ├── ReportView.tsx      # [NEW] 报告预览/确认
│   │   │   └── TaskControl.tsx     # [NEW] 任务控制面板
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx       # [NEW] 主仪表盘
│   │   │   ├── Tasks.tsx           # [NEW] 任务管理页
│   │   │   └── Reports.tsx         # [NEW] 报告管理页
│   │   ├── hooks/
│   │   │   └── useWebSocket.ts     # [NEW] WebSocket 实时订阅
│   │   └── lib/
│   │       └── api.ts              # [NEW] API 客户端
│   ├── Dockerfile
│   └── package.json
├── fuzz/
│   ├── syzkaller/                  # syzkaller 配置模板
│   │   └── linux_config.json      # [NEW]
│   └── aflpp/                      # AFL++ 配置 (Phase 2)
├── agent/
│   ├── agent.py                    # [NEW] VM 内 Agent 采集脚本
│   └── Dockerfile.agent
├── docker-compose.yml              # [NEW] 服务编排
├── Makefile                        # [NEW] 常用命令入口
└── docs/
    └── 操作系统AI辅助漏洞挖掘工程 实施方案 v2.docx  # 原始方案文档
```

## Phase 2/3 扩展目录 (Phase 1 预留扩展点)

```
BugHunter/                          # Phase 2/3 新增
├── backend/app/
│   ├── fuzz/
│   │   └── dynamorio.py           # [Phase 2] DynamoRIO 封装
│   ├── analysis/
│   │   ├── angr_bridge.py         # [Phase 3] Angr 符号执行桥接
│   │   └── ghidra.py              # [Phase 3] Ghidra Headless 反编译
│   └── fuzz/
│       └── diff_test.py           # [Phase 2] 差分测试模块
```

## 关键接口定义

```python
# backend/app/schemas/crash.py - 崩溃数据模型
from pydantic import BaseModel
from enum import Enum
from datetime import datetime

class CrashSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium" 
    HIGH = "high"
    CRITICAL = "critical"

class CrashClassification(str, Enum):
    REAL_VULN = "real_vuln"
    FALSE_POSITIVE = "false_positive"
    UNCERTAIN = "uncertain"

class StackFrame(BaseModel):
    module: str
    offset: str
    symbol: str | None

class CrashEvent(BaseModel):
    crash_id: str
    vm_id: str
    target_os: str
    timestamp: datetime
    crash_type: str              # UAF / OOB / race condition / ...
    stack_trace: list[StackFrame]
    stack_hash: str              # 去重哈希
    registers: dict[str, str]
    severity: CrashSeverity
    llm_classification: CrashClassification | None
    artifact_url: str            # MinIO 崩溃产物链接

class CrashConfirmRequest(BaseModel):
    crash_id: str
    classification: CrashClassification
    exploitability_adjust: int   # -3 到 +3 的评分微调
    notes: str | None
```

## 性能考量

- **Fuzz 并行度**：每台宿主机建议运行 4-8 个 VM 实例，每个 VM 分配 2-4 核心
- **崩溃聚类**：栈哈希计算复杂度 O(stack_depth)，内存哈希表查找 O(1)，单次聚类 ~1ms
- **LLM 调用策略**：崩溃先经启发式规则（sanitizer 类型、寄存器模式）预过滤，仅 Top-N 送入 LLM，避免 Token 成本爆炸
- **VM 快照**：使用 QEMU 写时复制 (qcow2 backing file) 实现秒级重置，避免每次完整恢复
- **WebSocket 推送**：采用频道订阅模式，按 task_id 隔离广播，避免全量推送

## 设计风格

采用 **Cyberpunk 暗色主题**，深色背景搭配霓虹色强调，营造安全工具的科技感和专业感。主色调选用电光蓝与警示橙，界面采用玻璃态卡片呈现崩溃信息，配合微妙的光效动画增强交互反馈。

## 页面规划

### 页面 1：主仪表盘 (Dashboard)

- **顶部导航栏**：Logo + 系统名称"BugHunter" + 导航菜单（仪表盘/任务/报告/设置）+ 通知图标
- **统计卡片区**：4 张玻璃态卡片横排，展示今日崩溃数、高危漏洞数、运行中任务数、LLM 调用量，数字带动态滚入动画
- **实时崩溃流**：左侧列表展示最近崩溃卡片（类型图标 + 摘要 + 严重级别标签 + 时间），悬浮高亮；右侧为选中崩溃的详情预览（栈回溯、寄存器、LLM 分类结果）
- **任务状态条**：底部展示当前运行任务进度条，带颜色指示（绿色=正常、黄色=发现崩溃、红色=异常停止）

### 页面 2：任务管理 (Tasks)

- **新建任务面板**：折叠式表单，下拉选择目标 OS、勾选扫描范围（内核驱动/系统服务/网络协议栈）、滑块设置时长
- **任务列表**：表格展示历史任务，列含任务 ID、目标、状态、崩溃数、耗时，支持按状态筛选
- **任务详情侧滑**：点击任务行展开侧边面板，展示覆盖率曲线图、崩溃时间线、VM 资源占用

### 页面 3：崩溃分析 (Crash Analysis)

- **崩溃卡片列表**：瀑布流布局展示经 LLM 分类后的崩溃卡片，每张卡片含崩溃类型徽章、严重级别色条、一句话描述
- **分类确认按钮组**：每张卡片底部三个按钮：【真实漏洞】(绿)【误报】(灰)【不确定, 继续分析】(橙)，点击即时提交
- **优先级星级**：可点击 1-3 星标记优先级
- **交互模式入口**：底部浮动操作按钮"进入交互模式"，点击后跳转专家调试面板

### 页面 4：报告中心 (Reports)

- **报告列表**：卡片式布局展示已生成的报告，含漏洞 ID、标题摘要、可利用性评分仪表盘、确认状态标签
- **报告预览**：点击卡片展开 Markdown 渲染的完整报告，支持【调高】【调低】评分微调、补充说明文本框
- **导出操作栏**：顶部固定操作栏含【确认并导出 PDF】【导出 Markdown】【发送到 Jira/飞书】按钮