import { Play } from "lucide-react";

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

interface TaskForm {
  target_os: string;
  target_kernel_version: string;
  scopes: string[];
  duration_hours: number;
  vm_count: number;
}

interface TaskControlProps {
  showForm: boolean;
  form: TaskForm;
  onFormChange: (form: TaskForm) => void;
  onToggleForm: () => void;
  onCreate: () => void;
}

export function TaskControl({ showForm, form, onFormChange, onToggleForm, onCreate }: TaskControlProps) {
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-end">
        <button
          onClick={onToggleForm}
          className="flex items-center gap-2 px-4 py-2.5 bg-cyber-blue hover:bg-cyber-blue-dark text-white rounded-lg text-sm font-medium transition-all duration-200 shadow-lg shadow-cyber-blue/20 hover:shadow-cyber-blue/30"
        >
          <Play className="w-4 h-4" />
          新建扫描任务
        </button>
      </div>

      {showForm && (
        <div className="glass-card p-6 animate-slide-up space-y-5">
          <h3 className="text-sm font-semibold text-cyber-text uppercase tracking-wider">新建扫描任务</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">目标系统</label>
              <select
                className="cyber-input w-full appearance-none bg-cyber-surface"
                value={form.target_os}
                onChange={(e) => onFormChange({ ...form, target_os: e.target.value })}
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
                onChange={(e) => onFormChange({ ...form, target_kernel_version: e.target.value })}
              />
            </div>
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">扫描时长（小时）</label>
              <input
                type="range"
                min={1}
                max={24}
                value={form.duration_hours}
                onChange={(e) => onFormChange({ ...form, duration_hours: Number(e.target.value) })}
                className="w-full accent-cyber-blue"
              />
              <p className="text-xs text-cyber-dim mt-1">{form.duration_hours} 小时</p>
            </div>
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">VM 数量</label>
              <select
                className="cyber-input w-full appearance-none bg-cyber-surface"
                value={form.vm_count}
                onChange={(e) => onFormChange({ ...form, vm_count: Number(e.target.value) })}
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
                      onFormChange({ ...form, scopes });
                    }}
                  />
                  {s.label}
                </label>
              ))}
            </div>
          </div>
          <div className="flex gap-3 pt-2">
            <button
              onClick={onCreate}
              className="px-6 py-2.5 bg-cyber-blue text-white rounded-lg text-sm font-medium hover:bg-cyber-blue-dark transition-colors"
            >
              启动自动化扫描
            </button>
            <button
              onClick={onToggleForm}
              className="px-6 py-2.5 border border-cyber-border text-cyber-muted rounded-lg text-sm hover:text-cyber-text transition-colors"
            >
              取消
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
