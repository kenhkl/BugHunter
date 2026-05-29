# BugHunter API 参考

Base URL: `http://localhost:8000`

所有端点返回 JSON。Swagger UI: http://localhost:8000/docs

---

## 任务管理

### 创建扫描任务

```
POST /api/tasks
```

请求体：

```json
{
  "target_os": "openeuler_24.03",
  "target_family": "linux",
  "scopes": ["kernel_driver"],
  "duration_hours": 6,
  "vm_count": 4,
  "image_path": "/var/lib/bughunter/images/openEuler-24.03.qcow2",
  "fuzz_engine": "syzkaller"
}
```

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| target_os | string | 是 | OS 标识，如 `openeuler_24.03`、`windows_10` |
| target_family | string | 否 | 系统类型，自动推断 |
| scopes | string[] | 是 | 扫描范围：kernel_driver, network_stack, file_system, ipc, system_service |
| duration_hours | int | 否 | 扫描时长（小时），默认 6 |
| vm_count | int | 否 | VM 数量，默认 4 |
| image_path | string | 否 | qcow2 镜像路径 |
| fuzz_engine | string | 否 | 引擎：syzkaller, aflpp, dynamorio（自动选择） |

响应：`201` Task 对象

### 获取任务列表

```
GET /api/tasks?status=running&limit=50&offset=0
```

响应：

```json
{
  "tasks": [...],
  "total": 10,
  "running": 2,
  "completed": 5
}
```

### 获取任务详情

```
GET /api/tasks/{task_id}
```

### 停止任务

```
POST /api/tasks/{task_id}/stop
```

### 删除任务

```
DELETE /api/tasks/{task_id}
```

---

## OS 管理

### 获取 OS 预置列表

```
GET /api/tasks/os/presets
```

响应：

```json
{
  "presets": [
    {"os_id": "openeuler_24.03", "display_name": "openEuler 24.03 LTS", "family": "linux", "has_image": false}
  ],
  "custom_count": 0
}
```

### 注册自定义 OS

```
POST /api/tasks/os/register
```

```json
{
  "os_id": "my_custom_linux",
  "display_name": "My Custom Linux",
  "family": "linux",
  "image_path": "/path/to/image.qcow2"
}
```

### 设置镜像路径

```
POST /api/tasks/os/set-image?os_id=openeuler_24.03&image_path=/path/to/image.qcow2
```

---

## 崩溃管理

### 获取崩溃列表

```
GET /api/crashes?task_id=xxx&limit=50&offset=0&unclassified_only=true
```

响应：

```json
{
  "crashes": [...],
  "total": 25,
  "classified": 20,
  "unclassified": 5,
  "real_vulns": 8
}
```

### 获取崩溃详情

```
GET /api/crashes/{crash_id}
```

### 人工分类崩溃

```
POST /api/crashes/classify
```

```json
{
  "crash_id": "xxx",
  "classification": "real_vuln",
  "exploitability_adjust": 1,
  "priority": 1,
  "notes": "Confirmed UAF in driver"
}
```

---

## 报告管理

### 获取报告列表

```
GET /api/reports?status=draft&limit=50&offset=0
```

### 获取报告详情

```
GET /api/reports/{report_id}
```

### 确认报告

```
POST /api/reports/{report_id}/confirm
```

```json
{
  "exploitability_adjust": 0,
  "notes": "Confirmed by manual review"
}
```

### 导出报告

```
POST /api/reports/{report_id}/export
```

```json
{
  "format": "markdown"
}
```

---

## 统计

### 全局统计

```
GET /api/stats
```

响应：

```json
{
  "active_tasks": 2,
  "total_crashes": 156,
  "high_severity_crashes": 23,
  "total_reports": 12,
  "vm_pool_available": 4
}
```

---

## WebSocket 实时推送

```
WS /ws/live/{task_id}
```

连接后接收 JSON 消息：

```json
// 任务状态变更
{"type": "task_status", "task_id": "xxx", "status": "running", "extra": {...}}

// 新崩溃事件
{"type": "crash_event", "task_id": "xxx", "data": {"crash_id": "...", "crash_type": "use-after-free", "severity": "high"}}
```

---

## 健康检查

```
GET /api/health
```

```json
{"status": "ok", "version": "0.1.0"}
```
