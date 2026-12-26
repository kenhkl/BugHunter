# BugHunter 分阶段技术方案 v3.0

> **项目定位**：AI 辅助的操作系统漏洞挖掘平台
> **核心目标**：实现"黑盒为主、白盒为辅"的全自动漏洞发现、分析与报告生成能力
> **更新日期**：2026-05-20

---

## 一、项目概述

BugHunter 是一个 AI 辅助的操作系统漏洞挖掘平台，核心目标是实现"黑盒为主、白盒为辅"的全自动漏洞发现、分析与报告生成能力。

### 核心功能

- **全自动模糊测试**：集成 syzkaller / AFL++ 对操作系统内核及用户态程序进行持续 Fuzz
- **崩溃智能聚类**：基于栈哈希去重 + LLM 分类器，自动筛选可被利用的疑似漏洞
- **AI 辅助分析**：RAG 检索历史漏洞上下文 + LLM 根因推导 + 可利用性评分 + 自动生成报告草稿
- **轻量人工确认面板**：Web 界面提供崩溃卡片浏览、漏洞分类确认（点击按钮）、评分微调、一键导出最终报告
- **VM 全生命周期管理**：自动创建/快照/恢复/销毁测试虚拟机，无需人工操作

---

## 二、分阶段策略

### Phase 1（MVP · 预计 3 个月）
**聚焦 Linux 内核 + syzkaller，跑通"Fuzz → 聚类 → LLM 分析 → 报告"全流程**

- 项目脚手架搭建（FastAPI + React + Docker Compose）
- Harness 调度中心与 VM 管理（Celery + libvirt/QEMU）
- syzkaller Fuzz 引擎集成与崩溃收集
- 栈哈希聚类去重 + LLM 崩溃分类器
- LLM 根因分析 + 可利用性评分 + 报告生成
- Web Dashboard 前端（仪表盘 / 任务管理 / 崩溃分析 / 报告中心）
- 端到端验证（LAVA-M 靶场 + CVE 复现环境）

### Phase 2（增强 · 预计 3-6 个月）
**二进制插桩 + Windows 用户态 + RAG 知识库 + 差分测试**

- DynamoRIO 动态插桩框架集成
- Windows PE 程序覆盖率引导 Fuzz
- LLM 辅助协议格式逆向生成结构化输入模板
- Milvus 向量数据库搭建
- CVE/Exploit-DB 数据爬取与向量化
- 差分测试模块（跨 OS 版本行为对比）

### Phase 3（攻坚 · 预计 6+ 个月）
**符号执行 + 二进制逆向 + 闭源内核漏洞挖掘**

- angr 符号执行引擎集成
- Ghidra Headless 反编译管线
- 闭源崩溃的根因分析增强
- syzkaller 扩展 Windows/macOS 内核 Fuzz（基于 Intel PT）
- 崩溃 POC 自动生成（触发级）
- 多架构 ARM64 支持

---

## 三、技术栈选型

| 层级 | 技术 | 选型理由 |
|------|------|----------|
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

---

## 四、系统架构

```
┌─────────────────────────────────────────────────────────┐
│                   前端层 (React + shadcn/ui)              │
│  Web Dashboard │ 崩溃卡片面板 │ 报告预览/确认 │ 任务控制   │
└────────────┬────────────────────────────────────────────┘
             │ REST API + WebSocket
┌────────────▼────────────────────────────────────────────┐
│                   API 网关层 (FastAPI)                    │
│              REST API │ WebSocket 实时推送                │
└────────────┬────────────────────────────────────────────┘
             │
┌────────────▼────────────────────────────────────────────┐
│                    核心服务层                             │
│  Harness 调度中心 │ Celery 任务队列 │ 崩溃聚类引擎        │
│  LLM 分析管线    │ 报告生成器                            │
└────────────┬────────────────────────────────────────────┘
             │
┌────────────▼────────────────────────────────────────────┐
│                    Fuzz 引擎层                            │
│  syzkaller 管理 │ AFL++ 管理 │ LLM 种子模板生成           │
└────────────┬────────────────────────────────────────────┘
             │
┌────────────▼────────────────────────────────────────────┐
│                虚拟机层 (libvirt/QEMU)                    │
│  VM 池管理 │ 快照/恢复 │ Agent 守护进程                   │
└────────────┬────────────────────────────────────────────┘
             │
┌────────────▼────────────────────────────────────────────┐
│                    存储层                                 │
│  PostgreSQL │ MinIO │ Redis                              │
└─────────────────────────────────────────────────────────┘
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

---

## 五、核心目录结构

```
BugHunter/
├── backend/
│   ├── app/
│   │   ├── api/                    # FastAPI 路由
│   │   │   ├── tasks.py           # 任务管理接口
│   │   │   ├── crashes.py         # 崩溃查询/分类接口
│   │   │   ├── reports.py         # 报告生成/确认接口
│   │   │   └── ws.py              # WebSocket 实时推送
│   │   ├── core/
│   │   │   ├── config.py          # 全局配置管理
│   │   │   ├── harness.py         # Harness 调度中心
│   │   │   └── security.py        # 鉴权与安全
│   │   ├── fuzz/
│   │   │   ├── syzkaller.py       # syzkaller 封装
│   │   │   ├── aflpp.py           # AFL++ 封装 (Phase 2)
│   │   │   └── seed_mutator.py    # LLM 种子模板生成
│   │   ├── crash/
│   │   │   ├── collector.py       # 崩溃收集器
│   │   │   ├── cluster.py         # 栈哈希聚类引擎
│   │   │   └── triage.py          # LLM 崩溃分类器
│   │   ├── analysis/
│   │   │   ├── llm_pipeline.py    # LLM 分析管线
│   │   │   ├── exploit_eval.py    # 可利用性评估
│   │   │   ├── rag.py             # RAG 检索 (Phase 2)
│   │   │   └── root_cause.py      # 根因推导
│   │   ├── report/
│   │   │   └── generator.py       # 报告生成器
│   │   ├── vm/
│   │   │   ├── manager.py         # libvirt VM 管理
│   │   │   ├── snapshot.py        # 快照/恢复管理
│   │   │   └── agent.py           # VM 内 Agent
│   │   ├── models/                # SQLAlchemy 数据模型
│   │   │   ├── task.py            # 任务模型
│   │   │   ├── crash.py           # 崩溃模型
│   │   │   └── report.py          # 报告模型
│   │   └── schemas/               # Pydantic 请求/响应模型
│   │       ├── task.py
│   │       ├── crash.py
│   │       └── report.py
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── CrashCard.tsx
│   │   │   ├── CrashList.tsx
│   │   │   ├── ReportView.tsx
│   │   │   └── TaskControl.tsx
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx
│   │   │   ├── Tasks.tsx
│   │   │   └── Reports.tsx
│   │   ├── hooks/
│   │   │   └── useWebSocket.ts
│   │   └── lib/
│   │       └── api.ts
│   ├── Dockerfile
│   └── package.json
├── fuzz/
│   ├── syzkaller/                  # syzkaller 配置模板
│   └── aflpp/                      # AFL++ 配置 (Phase 2)
├── agent/
│   ├── agent.py                    # VM 内 Agent
│   └── Dockerfile.agent
├── docker-compose.yml
├── Makefile
└── docs/
    ├── 操作系统AI辅助漏洞挖掘工程 实施方案 v2.docx  # 原始方案
    └── BugHunter分阶段技术方案.md                  # 本文档
```

### Phase 2/3 扩展目录

```
BugHunter/                          # Phase 2/3 新增
├── backend/app/
│   ├── api/
│   │   ├── phase2.py              # [Phase 2] 27 个 REST 接口
│   │   └── phase3.py              # [Phase 3] 25 个 REST 接口
│   ├── fuzz/
│   │   ├── dynamorio.py           # [Phase 2] DynamoRIO 封装
│   │   ├── aflpp.py               # [Phase 2] AFL++ 生命周期管理
│   │   ├── diff_test.py           # [Phase 2] 差分测试模块
│   │   ├── intel_pt.py            # [Phase 3] Intel PT 硬件覆盖率
│   │   └── arm64.py               # [Phase 3] ARM64 架构支持
│   ├── analysis/
│   │   ├── angr_bridge.py         # [Phase 3] angr 符号执行桥接
│   │   ├── ghidra.py              # [Phase 3] Ghidra Headless 反编译
│   │   ├── poc_generator.py       # [Phase 3] PoC 自动生成器
│   │   ├── rag.py                 # [Phase 2] RAG 语义检索
│   │   └── cve_crawler.py         # [Phase 2] CVE 数据爬取
│   └── fuzz/aflpp/
│       └── default_config.json    # [Phase 2] AFL++ 默认配置
├── frontend/src/components/
│   ├── CrashCard.tsx              # 崩溃卡片组件
│   ├── CrashList.tsx              # 崩溃列表组件
│   ├── ReportView.tsx             # 报告预览组件
│   └── TaskControl.tsx            # 任务控制组件
├── scripts/
│   └── init_timescale.sql         # TimescaleDB 初始化脚本
└── tests/
    ├── test_phase2.py             # [Phase 2] 58 个测试用例
    └── test_phase3.py             # [Phase 3] 65 个测试用例
```

---

## 六、关键接口定义

```python
# 崩溃数据模型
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

---

## 七、性能考量

- **Fuzz 并行度**：每台宿主机建议运行 4-8 个 VM 实例，每个 VM 分配 2-4 核心
- **崩溃聚类**：栈哈希计算复杂度 O(stack_depth)，内存哈希表查找 O(1)，单次聚类 ~1ms
- **LLM 调用策略**：崩溃先经启发式规则（sanitizer 类型、寄存器模式）预过滤，仅 Top-N 送入 LLM，避免 Token 成本爆炸
- **VM 快照**：使用 QEMU 写时复制 (qcow2 backing file) 实现秒级重置
- **WebSocket 推送**：采用频道订阅模式，按 task_id 隔离广播

---

## 八、UI 设计风格

采用 **Cyberpunk 暗色主题**，深色背景搭配霓虹色强调：

- 主色调：电光蓝 `#0EA5E9` / 深蓝 `#0284C7` / 浅蓝 `#38BDF8`
- 背景：深灰 `#0F172A` / `#1E293B` / `#334155`
- 文字：浅灰 `#F1F5F9` / `#94A3B8` / `#64748B`
- 功能色：成功 `#22C55E` / 警告 `#F97316` / 危险 `#EF4444` / 辅助 `#8B5CF6`
- 字体：Inter，标题 28px/700，副标题 18px/600，正文 14px/400

### 页面规划

#### 页面 1：主仪表盘 (Dashboard)
- 顶部导航栏：Logo + "BugHunter" + 导航菜单 + 通知图标
- 统计卡片区：4 张玻璃态卡片（今日崩溃数、高危漏洞数、运行中任务数、LLM 调用量）
- 实时崩溃流：左侧崩溃列表 + 右侧详情预览
- 任务状态条：底部运行中任务进度条（绿/黄/红指示）

#### 页面 2：任务管理 (Tasks)
- 新建任务面板：下拉选择 OS、勾选扫描范围、滑块设置时长
- 任务列表：表格展示（ID/目标/状态/崩溃数/耗时），按状态筛选
- 任务详情侧滑：覆盖率曲线图、崩溃时间线、VM 资源占用

#### 页面 3：崩溃分析 (Crash Analysis)
- 崩溃卡片列表：瀑布流布局，含类型徽章、严重级别色条、一句话描述
- 分类确认：【真实漏洞】(绿)【误报】(灰)【不确定，继续分析】(橙)
- 优先级星级：1-3 星标记
- 交互模式入口：浮动按钮进入专家调试面板

#### 页面 4：报告中心 (Reports)
- 报告列表：卡片式布局，含漏洞 ID、标题摘要、可利用性评分、确认状态
- 报告预览：Markdown 完整报告 + 评分微调 + 补充说明
- 导出操作栏：【确认并导出 PDF】【导出 Markdown】【发送到 Jira/飞书】

---

## 九、验收标准

### Phase 1 MVP 验收
1. ✅ 系统可自动创建 Linux 虚拟机并注入 Agent
2. ✅ syzkaller 可在 VM 内正常启动并对 Linux 内核进行 Fuzz
3. ✅ 崩溃可被自动收集、栈哈希聚类去重
4. ✅ LLM 可对崩溃进行分类（可利用/误报/不确定）
5. ✅ 报告草稿可由 LLM 自动生成，包含复现步骤、根因分析、修复建议
6. ✅ 人工可在 Web 界面上完成分类确认和报告导出（点击不超过 3 次鼠标）
7. ✅ 在 LAVA-M 靶场上 24 小时内触发已知漏洞类型崩溃
8. ✅ 人工可在 5 分钟内完成从"扫描完成"到"导出最终报告"的全过程

### Phase 2 验收
1. ✅ DynamoRIO 可对 Windows PE 程序进行覆盖率引导 Fuzz
2. ✅ RAG 知识库包含 5000+ CVE 详情，语义检索延迟 < 200ms
3. ✅ 差分测试可发现跨 OS 版本的行为差异

### Phase 3 验收
1. ✅ angr 符号执行可辅助攻克 Fuzz 无法覆盖的分支
2. ✅ Ghidra 反编译结果可由 LLM 转化为根因分析
3. ✅ 可在 Windows/macOS 内核上触发崩溃

---

## 十、版本历史

| 版本 | 日期 | 变更 |
|------|------|------|
| v1.0 | — | 初始方案 |
| v2.0 | — | 增加人工交互确认面板 |
| v3.0 | 2026-05-20 | 分阶段技术方案，基于可行性分析优化：LLM 种子变异改为协议格式逆向，增加二进制插桩/符号执行/反编译路线，务实化验收标准 |
| v3.1 | — | P0 落地：新增 blackbox/graybox/whitebox 扫描模式与 hypotheses 输入、崩溃证据门禁与结构化证据字段 |
| v3.2 | — | P0.2 落地：接入 RAG/CVE/patch/Ghidra/angr 假设生成，并在黑盒验证后回写假设状态形成闭环 |
| v3.3 | — | P1 落地：OS playbook 与假设驱动 Fuzz 指令、崩溃去重落库、报告 Markdown/JSON 导出 |
| v3.4 | — | P1-3 落地：API Key/JWT 鉴权、ingest 保护、租户隔离映射、审计日志、限流与 Alembic 迁移 |

---

## 十一、扫描模式与证据门禁（P0 已落地）

### 1. 三模式统一入口

`TaskCreate` 新增 `mode` 与 `hypotheses`：

- `blackbox`：纯黑盒 Fuzz（syzkaller / AFL++ / DynamoRIO），保持原有行为，默认模式。
- `graybox`：携带符号、二进制、内核配置、补丁版本、CVE 特征、覆盖率等灰盒信息。
- `whitebox`：携带源码/patch diff/CVE 分析得到的攻击假设（如 RAG、Ghidra、angr 产出）。

约束：`graybox` / `whitebox` 至少需要一条 `hypotheses`，否则创建任务时返回 422。
`Task.mode` 与 `Task.hypotheses`（JSON 文本）会随 Harness 调度写入 Celery `task_config`，
供后续引擎和假设闭环消费。

### 2. 崩溃证据门禁

新增 `backend/app/crash/evidence.py::CrashEvidenceGate`，评估最小证据集：

| 证据项 | 判定来源 |
|--------|----------|
| `crash_type` | 非空且不为 `unknown` |
| 崩溃现场 | `stack_trace` 或 `raw_log`/`raw_snippet`（含 `evidence` 内字段） |
| 可复现物 | `poc_code` / `artifact_url` / `evidence.reproducer` / `evidence.reproduced_count > 0` |
| 来源 | `vm_id` |

返回 `passed`、`status`（`missing` / `verified` / `reproduced`）、`missing`、`reason`。

接入点：

- `Crash` 模型新增 `evidence`、`evidence_status`、`evidence_gate_reason`。
- `LLMTriage.classify()` 叠加门禁：未通过时 `real_vuln` 降级为 `uncertain`，评分封顶 5.0、置信度封顶 40，并在 reasoning 中标注缺少项；`_fallback_classify()` 保持原行为以兼容既有测试。
- 自动报告草稿条件收紧为：`classification == real_vuln` 且证据门禁通过且评分 ≥ 7.0。
- 人工确认 `POST /api/crashes/classify` 支持补充 `evidence`；证据不足时确认为 `real_vuln` 返回 400。
- 采集与上报链路保留证据：`CrashCollector.parse_crash_log` 附加 `evidence.raw_log`；`fuzz/tasks.py::_report_crash` 与 `Harness.report_crash` 写入栈、寄存器、PoC、产物与证据门禁结果。

### 3. 白/灰盒假设 → 黑盒验证闭环（P0.2）

新增 `backend/app/analysis/hypotheses.py::HypothesisBuilder`，将已有分析产出统一为假设结构：

```json
{
  "id": "h-xxxxxxxxxx",
  "source": "rag | cve | patch_diff | ghidra | angr | manual",
  "title": "...",
  "description": "...",
  "vulnerability_type": "...",
  "target": "...",
  "cve_id": "CVE-...",
  "confidence": 0,
  "evidence": {},
  "test_plan": {"mode": "graybox|whitebox", "focus": "...", "validation": "blackbox_reproduce_and_evidence_gate"},
  "status": "proposed | confirmed",
  "created_at": "..."
}
```

入口与闭环：

- `POST /api/hypotheses/generate`：聚合 RAG 检索、CVE 记录、patch diff、Ghidra 分析、angr 结果，输出规范化去重后的假设列表。
- `GET/POST /api/tasks/{task_id}/hypotheses`：查看任务当前假设，或追加/替换分析阶段回填的假设；灰/白盒任务不允许清空为空列表。
- `crash/tasks.py::llm_classify_single`：当崩溃被判定为 `real_vuln` 且证据门禁通过时，用 `HypothesisBuilder.match_crash()` 关联任务假设，将命中项标记为 `confirmed`，写入 `confirmed_by`、`match_score`、`match_reasons`，并把匹配摘要保存在 `Crash.evidence.matched_hypotheses`。
- 假设去重按 `source + cve_id`（或 `source + target + vulnerability_type + title`）合并；合并时保留更高置信度、合并证据，且不丢失已确认状态。

---

## 十二、假设驱动验证与报告闭环（P1 已落地）

### 1. OS Playbooks 与假设驱动 Fuzz

新增 `backend/app/fuzz/playbooks.py`：

- `get_playbook(target_os, family, scope)`：按 `linux` / `windows` / `darwin` / `other` 提供默认引擎、scope、syscall 集合、字典词与说明；`system_service` scope 给出用户态引擎提示。
- `build_fuzz_directives(mode, hypotheses, playbook, target_os, scope)`：
  - `blackbox`：输出 `strategy=coverage_guided`，使用 playbook 默认字典；
  - `graybox` / `whitebox`：输出 `strategy=hypothesis_directed`，从假设提取 `focus_symbols`、`focus_syscalls`、`dictionary`、`seed_inputs`（`trigger_input_hex`）与假设摘要。
- `materialize_afl_inputs()`：把假设种子写入 AFL++ 输入目录，把字典写入字典文件。
- Harness 在任务启动时调用 playbook/directives 构建，随 `task_config` 下发给 Celery；
  - syzkaller 将 `focus_syscalls` 写入 `enable_syscalls`，并在 workdir 生成 `directives.json`；
  - AFL++ 任务启动前落盘假设种子与字典。
- 假设生命周期：任务启动时 `proposed → verifying`；崩溃确认命中时 `→ confirmed`；任务完成仍未命中的转为 `rejected`；任务失败/取消时退回 `proposed`。

### 2. 崩溃去重落库

新增 `backend/app/crash/dedup.py`：

- `compute_stack_hash()` 基于调用栈生成 16 位哈希；
- `find_duplicate_sync()` / `find_duplicate_async()` 按 `task_id + stack_hash` 查询已有崩溃；
- `fuzz/tasks.py::_report_crash` 与 `Harness.report_crash` 在创建崩溃时自动写入 `Crash.duplicate_of`；
- 重复崩溃不自动生成报告草稿；`/api/crashes` 支持 `exclude_duplicates=true` 过滤。

### 3. 报告内容与导出

新增 `backend/app/report/exporter.py`，导出内容包含崩溃证据、门禁结论、PoC、调用栈、原始日志与命中假设：

- `POST /api/reports/{report_id}/export` 支持 `markdown` / `json`，返回 `export_content` 与 `export_filename`，并记录 `exported` / `export_format` / `exported_at`；
- 报告草稿条件保持：`real_vuln` + 证据门禁通过 + 评分 ≥ 7.0 + 非重复崩溃。

---

## 十三、安全与商用基线（P1-3 已落地）

### 1. 鉴权

配置项：

- `BUGHUNTER_API_KEY`：设置后所有 `/api/*`（除 `/api/health`、`/api/auth/token`）必须携带 `X-API-Key` 或 `Authorization: Bearer <jwt>`；
- 未设置时保持开发放行模式，启动日志会打印警告，生产环境必须设置；
- `/api/crashes/ingest` 同样受全局鉴权保护；
- `POST /api/auth/token` 可用 API Key 换取 JWT Bearer Token（HS256，`SECRET_KEY` 签名）。

### 2. 多租户隔离

为避免对已有 `tasks/crashes/reports` 表做破坏性变更，采用独立归属映射表 `task_tenants(task_id, tenant_id)`：

- 请求头 `X-Tenant-Id` 缺省为 `default`，格式非法返回 400；
- 创建任务时写入 `task_tenants` 映射，崩溃与报告通过 `task_id` 继承租户；
- 任务、崩溃、报告、统计、假设接口均按租户过滤；跨租户访问返回 404；
- 无映射的旧任务自动归入 `default` 租户，保持向后兼容。

### 3. 审计与限流

- 变更请求（`POST/PUT/PATCH/DELETE`）在 `bughunter.audit` logger 输出结构化 JSON，并持久化到 `audit_logs` 表（租户、操作者、路径、状态码、客户端 IP、User-Agent、时间）；
- `RATE_LIMIT_PER_MINUTE` 设置后启用进程内滑动窗口限流，超限返回 429（按租户或客户端 IP 计数）；
- `AUDIT_LOG_ENABLED` 可关闭审计。

### 4. 数据库迁移

新增 Alembic 脚手架（`backend/alembic.ini`、`backend/migrations/`）：

- `20261226_0001_audit_log`：创建 `audit_logs` 表；
- `20261226_0002_task_tenants`：创建 `task_tenants` 映射表；
- 部署时执行：`cd backend && alembic upgrade head`；新库仍可由 `create_all` 初始化。

