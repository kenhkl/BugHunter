import { useState, useEffect } from "react";
import { Play } from "lucide-react";
import { listOSPresets, type OSInfo } from "@/lib/api";

const scopeOptions = [
  { value: "kernel_driver", label: "内核驱动" },
  { value: "system_service", label: "系统服务" },
  { value: "network_stack", label: "网络协议栈" },
  { value: "file_system", label: "文件系统" },
  { value: "ipc", label: "IPC" },
];

const familyLabels: Record<string, string> = {
  linux: "Linux",
  windows: "Windows",
  darwin: "macOS",
  other: "Other",
};

interface TaskForm {
  target_os: string;
  target_family: string;
  target_kernel_version: string;
  scopes: string[];
  duration_hours: number;
  vm_count: number;
  image_path: string;
  image_format: string;
}

interface TaskControlProps {
  showForm: boolean;
  form: TaskForm;
  onFormChange: (form: TaskForm) => void;
  onToggleForm: () => void;
  onCreate: () => void;
}

export function TaskControl({ showForm, form, onFormChange, onToggleForm, onCreate }: TaskControlProps) {
  const [osPresets, setOsPresets] = useState<OSInfo[]>([]);
  const [isCustomOS, setIsCustomOS] = useState(false);

  useEffect(() => {
    listOSPresets().then((res) => setOsPresets(res.data.presets)).catch(() => {});
  }, []);

  const handleOSSelect = (value: string) => {
    if (value === "__custom__") {
      setIsCustomOS(true);
      onFormChange({ ...form, target_os: "", target_family: "linux" });
    } else {
      setIsCustomOS(false);
      const preset = osPresets.find((p) => p.os_id === value);
      onFormChange({
        ...form,
        target_os: value,
        target_family: preset?.family || "linux",
      });
    }
  };

  // 按 family 分组
  const groupedPresets = osPresets.reduce<Record<string, OSInfo[]>>((acc, p) => {
    (acc[p.family] = acc[p.family] || []).push(p);
    return acc;
  }, {});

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
            {/* OS 选择 */}
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">目标系统</label>
              <select
                className="cyber-input w-full appearance-none bg-cyber-surface"
                value={isCustomOS ? "__custom__" : form.target_os}
                onChange={(e) => handleOSSelect(e.target.value)}
              >
                {Object.entries(groupedPresets).map(([family, presets]) => (
                  <optgroup key={family} label={familyLabels[family] || family}>
                    {presets.map((o) => (
                      <option key={o.os_id} value={o.os_id}>
                        {o.display_name}{o.has_image ? " ✓" : ""}
                      </option>
                    ))}
                  </optgroup>
                ))}
                <option value="__custom__">自定义 / 本地版本...</option>
              </select>
            </div>

            {/* 自定义 OS 名称 */}
            {isCustomOS && (
              <div>
                <label className="block text-xs text-cyber-dim mb-1.5">OS 名称</label>
                <input
                  className="cyber-input w-full"
                  placeholder="e.g. my_custom_linux, openeuler_24.03"
                  value={form.target_os}
                  onChange={(e) => onFormChange({ ...form, target_os: e.target.value })}
                />
              </div>
            )}

            {/* OS Family */}
            {isCustomOS && (
              <div>
                <label className="block text-xs text-cyber-dim mb-1.5">系统类型</label>
                <select
                  className="cyber-input w-full appearance-none bg-cyber-surface"
                  value={form.target_family}
                  onChange={(e) => onFormChange({ ...form, target_family: e.target.value })}
                >
                  <option value="linux">Linux / openEuler</option>
                  <option value="windows">Windows</option>
                  <option value="darwin">macOS</option>
                  <option value="other">其他</option>
                </select>
              </div>
            )}

            {/* 内核版本 */}
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">内核版本（可选）</label>
              <input
                className="cyber-input w-full"
                placeholder="e.g. 6.1.90"
                value={form.target_kernel_version}
                onChange={(e) => onFormChange({ ...form, target_kernel_version: e.target.value })}
              />
            </div>

            {/* 镜像路径 */}
            <div>
              <label className="block text-xs text-cyber-dim mb-1.5">VM 镜像路径（可选）</label>
              <input
                className="cyber-input w-full"
                placeholder="/path/to/image.qcow2 或 ISO 路径"
                value={form.image_path}
                onChange={(e) => onFormChange({ ...form, image_path: e.target.value })}
              />
              <p className="text-[10px] text-cyber-dim mt-1">支持 qcow2/vmdk/iso，留空使用默认模板</p>
            </div>

            {/* 扫描时长 */}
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

            {/* VM 数量 */}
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

          {/* 扫描范围 */}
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

          {/* 操作按钮 */}
          <div className="flex gap-3 pt-2">
            <button
              onClick={onCreate}
              disabled={isCustomOS && !form.target_os}
              className="px-6 py-2.5 bg-cyber-blue text-white rounded-lg text-sm font-medium hover:bg-cyber-blue-dark transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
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
