import { useState, useEffect } from "react";
import {
  Square, Trash2, ChevronDown, ChevronRight,
  Clock, Target, Activity, Cpu,
} from "lucide-react";
import { listTasks, createTask, stopTask, deleteTask, type Task } from "@/lib/api";
import { TaskControl } from "@/components/TaskControl";

const statusMap: Record<string, { label: string; cls: string }> = {
  pending: { label: "等待中", cls: "text-cyber-dim bg-cyber-border/30" },
  running: { label: "运行中", cls: "text-cyber-success bg-cyber-success/10" },
  paused: { label: "已暂停", cls: "text-cyber-warning bg-cyber-warning/10" },
  completed: { label: "已完成", cls: "text-cyber-blue bg-cyber-blue/10" },
  failed: { label: "失败", cls: "text-cyber-danger bg-cyber-danger/10" },
  cancelled: { label: "已取消", cls: "text-cyber-dim bg-cyber-border/20" },
};

export default function Tasks() {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [total, setTotal] = useState(0);
  const [running, setRunning] = useState(0);
  const [completed, setCompleted] = useState(0);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({
    target_os: "linux_6.1",
    target_family: "linux",
    target_kernel_version: "",
    scopes: ["kernel_driver"],
    duration_hours: 6,
    vm_count: 4,
    image_path: "",
    image_format: "",
  });
  const [expandedTask, setExpandedTask] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("");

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

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-cyber-text">任务管理</h2>
          <p className="text-sm text-cyber-dim mt-1">
            {running} 运行中 · {completed} 已完成 · 共 {total} 个任务
          </p>
        </div>
      </div>

      <TaskControl
        showForm={showForm}
        form={form}
        onFormChange={setForm}
        onToggleForm={() => setShowForm(!showForm)}
        onCreate={handleCreate}
      />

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

      <div className="space-y-3">
        {tasks.map((task) => {
          const st = statusMap[task.status] ?? { label: task.status, cls: "text-cyber-dim" };
          const isExpanded = expandedTask === task.id;
          return (
            <div key={task.id} className="glass-card overflow-hidden transition-all duration-300">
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
