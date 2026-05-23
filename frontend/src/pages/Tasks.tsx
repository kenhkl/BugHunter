import { useState, useEffect } from "react";
import {
  Play, Square, Trash2, ChevronDown, ChevronRight,
  Clock, Target, Activity, Cpu,
} from "lucide-react";
import { listTasks, createTask, stopTask, deleteTask, type Task } from "@/lib/api";

const osOptions = [
  { value: "linux_5.15", label: "Linux 5.15 LTS" },
  { value: "linux_6.1", label: "Linux 6.1 LTS" },
  { value: "linux_6.6", label: "Linux 6.6 LTS" },
];

const scopeOptions = [
  { value: "kernel_driver", label: "内核驱动" },
  { value: "system_service", label: "系统服务" },
  { value: "network_stack", label: "网络协议栈" },
  { value: "file_system", label: "文件系统" },
  { value: "ipc", label: "IPC" },
];

export default function Tasks() {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [total, setTotal] = useState(0);
  const [running, setRunning] = useState(0);
  const [completed, setCompleted] = useState(0);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({
    target_os: "linux_6.1",
    target_kernel_version: "",
    scopes: ["kernel_driver"],
    duration_hours: 6,
    vm_count: 4,
  });
  const [expandedTask, setExpandedTask] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>("");

  const load = async () => {
    const params: Record<string, string | number> = {};
    if (statusFilter) params.status = statusFilter;
    const res = await listTasks(params);
    setTasks(res.data.tasks);
    setTotal(res.data.total);
    setRunning(res.data.running);
    setCompleted(res.data.completed);
  };

  useEffect(() => { load(); }, [statusFilter]);
  useEffect(() => {
    const interval = setInterval(load, 10000);
    return () => clearInterval(interval);
  }, [statusFilter]);

  const handleCreate = async () => {
    await createTask(form);
    setShowForm(false);
    load();
  };

  const statusMap: Record<string, { label: string; cls: string }> = {
    pending: { label: "等待中", cls: "text-cyber-dim bg-cyber-border/30" },
    running: { label: "运行中", cls: "text-cyber-success bg-cyber-success/10" },
    paused: { label: "已暂停", cls: "text-cyber-warning bg-cyber-warning/10" },
    completed: { label: "已完成", cls: "text-cyber-blue bg-cyber-blue/10" },
    failed: { label: "失败", cls: "text-cyber-danger bg-cyber-danger/10" },
    cancelled: { label: "已取消", cls: "text-cyber-dim bg-cyber-border/20" },
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-cyber-text">任务管理</h2>
          <p className="text-sm text-cyber-dim mt-1">
            {running} 运行中 · {completed} 已完成 · 共 {total} 个任务
          </p>
        </div>
        <button
          onClick={() => setShowForm(!showForm)}
          className="flex items-center gap-2 px-4 py-2.5 bg-cyber-blue hover:bg-cyber-blue-dark text-white rounded-lg text-sm font-medium transition-all duration-200 shadow-lg shadow-cyber-blue/20 hover:shadow-cyber-blue/30"
        >
          <Play className="w-4 h-4" />
          新建扫描任务
        </button>
      </div>

      {/* New Task Form */}
      {showForm && (
        <div className="glass-card p-6 animate-slide-up space-y-5">
          <h3 className="text-sm font-semibold text-cyber-text uppercase tracking-wider">新建扫描任务</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">目标系统</label>
              <select
                className="cyber-input w-full appearance-none bg-cyber-surface"
                value={form.target_os}
                onChange={(e) => setForm({ ...form, target_os: e.target.value })}
              >
                {osOptions.map((o) => (
                  <option key={o.value} value={o.value}>{o.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">内核版本（可选）</label>
              <input
                className="cyber-input w-full"
                placeholder="e.g. 6.1.90"
                value={form.target_kernel_version}
                onChange={(e) => setForm({ ...form, target_kernel_version: e.target.value })}
              />
            </div>
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">扫描时长（小时）</label>
              <input
                type="range"
                min={1}
                max={24}
                value={form.duration_hours}
                onChange={(e) => setForm({ ...form, duration_hours: Number(e.target.value) })}
                className="w-full accent-cyber-blue"
              />
              <p className="text-xs text-cyber-dim mt-1">{form.duration_hours} 小时</p>
            </div>
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">VM 数量</label>
              <select
                className="cyber-input w-full appearance-none bg-cyber-surface"
                value={form.vm_count}
                onChange={(e) => setForm({ ...form, vm_count: Number(e.target.value) })}
              >
                {[1, 2, 4, 8, 16].map((n) => (
                  <option key={n} value={n}>{n} 实例</option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs text-cyber-dim mb-2">扫描范围</label>
            <div className="flex flex-wrap gap-2">
              {scopeOptions.map((s) => (
                <label
                  key={s.value}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer border transition-all ${
                    form.scopes.includes(s.value)
                      ? "border-cyber-blue text-cyber-blue bg-cyber-blue/10"
                      : "border-cyber-border text-cyber-muted hover:border-cyber-dim"
                  }`}
                >
                  <input
                    type="checkbox"
                    className="sr-only"
                    checked={form.scopes.includes(s.value)}
                    onChange={() => {
                      const scopes = form.scopes.includes(s.value)
                        ? form.scopes.filter((x) => x !== s.value)
                        : [...form.scopes, s.value];
                      setForm({ ...form, scopes });
                    }}
                  />
                  {s.label}
                </label>
              ))}
            </div>
          </div>
          <div className="flex gap-3 pt-2">
            <button
              onClick={handleCreate}
              className="px-6 py-2.5 bg-cyber-blue text-white rounded-lg text-sm font-medium hover:bg-cyber-blue-dark transition-colors"
            >
              启动自动化扫描
            </button>
            <button
              onClick={() => setShowForm(false)}
              className="px-6 py-2.5 border border-cyber-border text-cyber-muted rounded-lg text-sm hover:text-cyber-text transition-colors"
            >
              取消
            </button>
          </div>
        </div>
      )}

      {/* Filter */}
      <div className="flex gap-2">
        {["", "running", "completed", "failed", "cancelled"].map((s) => (
          <button
            key={s}
            onClick={() => setStatusFilter(s)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
              statusFilter === s
                ? "bg-cyber-blue/10 text-cyber-blue border border-cyber-blue/30"
                : "text-cyber-muted border border-cyber-border hover:border-cyber-dim"
            }`}
          >
            {s ? statusMap[s]?.label ?? s : "全部"}
          </button>
        ))}
      </div>

      {/* Task List */}
      <div className="space-y-3">
        {tasks.map((task) => {
          const st = statusMap[task.status] ?? { label: task.status, cls: "text-cyber-dim" };
          const isExpanded = expandedTask === task.id;
          return (
            <div
              key={task.id}
              className="glass-card overflow-hidden transition-all duration-300"
            >
              <div
                className="p-4 flex items-center gap-4 cursor-pointer hover:bg-cyber-border/10"
                onClick={() => setExpandedTask(isExpanded ? null : task.id)}
              >
                <div className="flex-1 grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div>
                    <p className="text-xs text-cyber-dim">任务</p>
                    <p className="text-sm font-mono text-cyber-text truncate">{task.id.slice(0, 12)}...</p>
                  </div>
                  <div>
                    <p className="text-xs text-cyber-dim">目标</p>
                    <p className="text-sm text-cyber-text">{task.target_os}</p>
                  </div>
                  <div>
                    <p className="text-xs text-cyber-dim">状态</p>
                    <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${st.cls}`}>
                      {st.label}
                    </span>
                  </div>
                  <div>
                    <p className="text-xs text-cyber-dim">崩溃</p>
                    <p className="text-sm text-cyber-text font-mono">{task.crash_count}</p>
                  </div>
                </div>
                <div className="flex gap-1">
                  {task.status === "running" && (
                    <button onClick={(e) => { e.stopPropagation(); stopTask(task.id).then(load); }}
                      className="p-1.5 rounded hover:bg-cyber-warning/10 text-cyber-warning">
                      <Square className="w-4 h-4" />
                    </button>
                  )}
                  <button onClick={(e) => { e.stopPropagation(); deleteTask(task.id).then(load); }}
                    className="p-1.5 rounded hover:bg-cyber-danger/10 text-cyber-danger">
                    <Trash2 className="w-4 h-4" />
                  </button>
                  {isExpanded ? <ChevronDown className="w-4 h-4 text-cyber-dim" /> : <ChevronRight className="w-4 h-4 text-cyber-dim" />}
                </div>
              </div>

              {/* Expanded Detail */}
              {isExpanded && (
                <div className="px-4 pb-4 pt-2 border-t border-cyber-border/50 animate-slide-up grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="flex items-center gap-3 p-3 bg-cyber-bg rounded-lg">
                    <Clock className="w-5 h-5 text-cyber-blue" />
                    <div>
                      <p className="text-xs text-cyber-dim">计划时长</p>
                      <p className="text-sm text-cyber-text">{task.duration_hours}h</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3 p-3 bg-cyber-bg rounded-lg">
                    <Cpu className="w-5 h-5 text-cyber-purple" />
                    <div>
                      <p className="text-xs text-cyber-dim">VM 数量</p>
                      <p className="text-sm text-cyber-text">{task.vm_count} 实例</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3 p-3 bg-cyber-bg rounded-lg">
                    <Activity className="w-5 h-5 text-cyber-success" />
                    <div>
                      <p className="text-xs text-cyber-dim">覆盖率</p>
                      <p className="text-sm text-cyber-text">{task.coverage_percent ?? "--"}%</p>
                    </div>
                  </div>
                  {task.error_message && (
                    <div className="md:col-span-3 p-3 bg-cyber-danger/10 border border-cyber-danger/30 rounded-lg">
                      <p className="text-xs text-cyber-danger font-medium">错误</p>
                      <p className="text-sm text-cyber-danger/80 mt-1 font-mono">{task.error_message}</p>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}

        {tasks.length === 0 && (
          <div className="text-center py-16">
            <Target className="w-12 h-12 mx-auto mb-4 text-cyber-dim/30" />
            <p className="text-cyber-muted">暂无任务</p>
            <p className="text-sm text-cyber-dim mt-1">点击"新建扫描任务"开始漏洞挖掘</p>
          </div>
        )}
      </div>
    </div>
  );
}
