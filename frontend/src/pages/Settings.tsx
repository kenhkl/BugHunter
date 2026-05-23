import { useState } from "react";
import { Key, Database, Cpu, Save, Check } from "lucide-react";

export default function Settings() {
  const [saved, setSaved] = useState(false);
  const [config, setConfig] = useState({
    openai_key: "••••••••••••••••",
    anthropic_key: "••••••••••••••••",
    local_llm_url: "http://localhost:8080/v1",
    local_llm_model: "Qwen2-72B",
    syzkaller_path: "/opt/syzkaller",
    vm_pool_size: 4,
    libvirt_uri: "qemu:///system",
  });

  const handleSave = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const inputCls = "cyber-input w-full bg-cyber-bg";
  const labelCls = "block text-xs text-cyber-dim mb-1.5";

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h2 className="text-xl font-bold text-cyber-text">系统设置</h2>
        <p className="text-sm text-cyber-dim mt-1">配置 LLM 密钥、Fuzz 引擎路径与 VM 池参数</p>
      </div>

      {/* LLM Configuration */}
      <div className="glass-card p-6 space-y-5">
        <div className="flex items-center gap-3 mb-2">
          <div className="w-8 h-8 rounded-lg bg-cyber-purple/10 flex items-center justify-center">
            <Key className="w-4 h-4 text-cyber-purple" />
          </div>
          <h3 className="text-sm font-semibold text-cyber-text">大模型 API</h3>
        </div>

        <div>
          <label className={labelCls}>OpenAI API Key</label>
          <input
            type="password"
            className={inputCls}
            value={config.openai_key}
            onChange={(e) => setConfig({ ...config, openai_key: e.target.value })}
          />
        </div>
        <div>
          <label className={labelCls}>Anthropic API Key</label>
          <input
            type="password"
            className={inputCls}
            value={config.anthropic_key}
            onChange={(e) => setConfig({ ...config, anthropic_key: e.target.value })}
          />
        </div>
        <div>
          <label className={labelCls}>本地 LLM 地址</label>
          <input
            className={inputCls}
            value={config.local_llm_url}
            onChange={(e) => setConfig({ ...config, local_llm_url: e.target.value })}
            placeholder="http://localhost:8080/v1"
          />
        </div>
        <div>
          <label className={labelCls}>本地模型名称</label>
          <input
            className={inputCls}
            value={config.local_llm_model}
            onChange={(e) => setConfig({ ...config, local_llm_model: e.target.value })}
          />
        </div>
      </div>

      {/* Fuzz Engine */}
      <div className="glass-card p-6 space-y-5">
        <div className="flex items-center gap-3 mb-2">
          <div className="w-8 h-8 rounded-lg bg-cyber-blue/10 flex items-center justify-center">
            <Cpu className="w-4 h-4 text-cyber-blue" />
          </div>
          <h3 className="text-sm font-semibold text-cyber-text">Fuzz 引擎</h3>
        </div>

        <div>
          <label className={labelCls}>syzkaller 路径</label>
          <input
            className={inputCls}
            value={config.syzkaller_path}
            onChange={(e) => setConfig({ ...config, syzkaller_path: e.target.value })}
          />
        </div>
        <div>
          <label className={labelCls}>libvirt URI</label>
          <input
            className={inputCls}
            value={config.libvirt_uri}
            onChange={(e) => setConfig({ ...config, libvirt_uri: e.target.value })}
          />
        </div>
        <div>
          <label className={labelCls}>VM 池大小</label>
          <input
            type="range"
            min={1}
            max={16}
            value={config.vm_pool_size}
            onChange={(e) => setConfig({ ...config, vm_pool_size: Number(e.target.value) })}
            className="w-full accent-cyber-blue"
          />
          <p className="text-xs text-cyber-dim mt-1">{config.vm_pool_size} 实例</p>
        </div>
      </div>

      {/* Save */}
      <button
        onClick={handleSave}
        className="flex items-center gap-2 px-6 py-2.5 bg-cyber-blue hover:bg-cyber-blue-dark text-white rounded-lg text-sm font-medium transition-all duration-200 shadow-lg shadow-cyber-blue/20"
      >
        {saved ? (
          <>
            <Check className="w-4 h-4" /> 已保存
          </>
        ) : (
          <>
            <Save className="w-4 h-4" /> 保存配置
          </>
        )}
      </button>
    </div>
  );
}
