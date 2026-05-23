import { useState, useEffect } from "react";
import { AlertTriangle, Bug, Play, Zap } from "lucide-react";
import { StatCard } from "@/components/StatCard";
import { getStats, listCrashes, type CrashItem, type StatsResponse } from "@/lib/api";

export default function Dashboard() {
  const [stats, setStats] = useState<StatsResponse>({
    active_tasks: 0,
    total_crashes: 0,
    high_severity_crashes: 0,
    total_reports: 0,
    vm_pool_available: 4,
  });
  const [recentCrashes, setRecentCrashes] = useState<CrashItem[]>([]);
  const [selectedCrash, setSelectedCrash] = useState<CrashItem | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      const [statsRes, crashesRes] = await Promise.allSettled([getStats(), listCrashes({ limit: 20 })]);
      if (statsRes.status === "fulfilled") setStats(statsRes.value.data);
      if (crashesRes.status === "fulfilled") {
        setRecentCrashes(crashesRes.value.data.crashes);
      }
      setLoading(false);
    };
    load();
    const interval = setInterval(load, 15000);
    return () => clearInterval(interval);
  }, []);

  const severityColor = (s: string) => {
    switch (s) {
      case "critical": return "bg-cyber-danger";
      case "high": return "bg-cyber-warning";
      case "medium": return "bg-cyber-blue";
      default: return "bg-cyber-muted";
    }
  };

  const classificationLabel = (c: string | null) => {
    switch (c) {
      case "real_vuln": return { text: "真实漏洞", cls: "text-cyber-success border-cyber-success/30 bg-cyber-success/10" };
      case "false_positive": return { text: "误报", cls: "text-cyber-dim border-cyber-dim/30 bg-cyber-dim/10" };
      case "uncertain": return { text: "待确认", cls: "text-cyber-warning border-cyber-warning/30 bg-cyber-warning/10" };
      default: return { text: "未分类", cls: "text-cyber-muted border-cyber-muted/30 bg-cyber-muted/10" };
    }
  };

  return (
    <div className="space-y-6">
      {/* Stats Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard icon={AlertTriangle} label="今日崩溃" value={stats.total_crashes} color="orange" />
        <StatCard icon={Bug} label="高危漏洞" value={stats.high_severity_crashes} color="blue" />
        <StatCard icon={Play} label="运行中任务" value={stats.active_tasks} color="green" />
        <StatCard icon={Zap} label="LLM 调用" value={stats.total_reports} color="purple" />
      </div>

      {/* Crash Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: Crash List */}
        <div className="lg:col-span-1 glass-card p-4 max-h-[calc(100vh-280px)] overflow-auto">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-cyber-text uppercase tracking-wider">
              实时崩溃流
            </h3>
            <span className="flex items-center gap-1.5 text-xs text-cyber-muted">
              <span className="w-2 h-2 rounded-full bg-cyber-success animate-pulse" />
              Live
            </span>
          </div>

          {loading ? (
            <div className="space-y-3">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="animate-pulse bg-cyber-border/30 rounded-lg h-20" />
              ))}
            </div>
          ) : recentCrashes.length === 0 ? (
            <div className="text-center py-12 text-cyber-dim">
              <AlertTriangle className="w-10 h-10 mx-auto mb-3 opacity-30" />
              <p className="text-sm">暂无崩溃事件</p>
              <p className="text-xs mt-1">启动 Fuzz 任务后崩溃将在此显示</p>
            </div>
          ) : (
            <div className="space-y-2">
              {recentCrashes.map((crash) => {
                const lbl = classificationLabel(crash.llm_classification);
                return (
                  <button
                    key={crash.id}
                    onClick={() => setSelectedCrash(crash)}
                    className={`w-full text-left p-3 rounded-lg transition-all duration-200 hover:bg-cyber-border/30 border border-transparent hover:border-cyber-border/50 ${
                      selectedCrash?.id === crash.id ? "bg-cyber-border/30 border-cyber-blue/30" : ""
                    }`}
                  >
                    <div className="flex items-center gap-2 mb-1.5">
                      <span className={`w-2 h-2 rounded-full ${severityColor(crash.severity)}`} />
                      <span className="text-xs font-medium text-cyber-text truncate">
                        {crash.crash_type || "未知崩溃"}
                      </span>
                      <span className={`ml-auto text-[10px] px-1.5 py-0.5 rounded border ${lbl.cls}`}>
                        {lbl.text}
                      </span>
                    </div>
                    <p className="text-xs text-cyber-dim truncate">
                      {crash.stack_trace?.[0]?.module ?? "unknown"} · {crash.stack_trace?.[0]?.offset ?? "N/A"}
                    </p>
                    <p className="text-[10px] text-cyber-dim mt-1">
                      {new Date(crash.created_at).toLocaleTimeString()}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Crash Detail */}
        <div className="lg:col-span-2 glass-card p-5 max-h-[calc(100vh-280px)] overflow-auto">
          {selectedCrash ? (
            <div className="animate-fade-in space-y-5">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-lg font-bold text-cyber-text">{selectedCrash.crash_type || "未知崩溃类型"}</h3>
                  <p className="text-xs text-cyber-dim mt-1">ID: {selectedCrash.id}</p>
                </div>
                <span className={`px-3 py-1 rounded-full text-xs font-medium border ${
                  classificationLabel(selectedCrash.llm_classification).cls
                }`}>
                  {classificationLabel(selectedCrash.llm_classification).text}
                </span>
              </div>

              {/* Stack Trace */}
              <div>
                <h4 className="text-xs font-semibold text-cyber-muted uppercase tracking-wider mb-2">栈回溯</h4>
                <div className="bg-cyber-bg rounded-lg p-4 font-mono text-xs space-y-1">
                  {selectedCrash.stack_trace?.map((frame, i) => (
                    <div key={i} className="flex gap-2 text-cyber-text/80">
                      <span className="text-cyber-dim select-none">{String(i).padStart(2, "0")}</span>
                      <span className="text-cyber-blue">{frame.module}</span>
                      <span>+</span>
                      <span>{frame.offset}</span>
                      {frame.symbol && <span className="text-cyber-purple">({frame.symbol})</span>}
                    </div>
                  ))}
                </div>
              </div>

              {/* Registers */}
              {selectedCrash.registers && Object.keys(selectedCrash.registers).length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-cyber-muted uppercase tracking-wider mb-2">寄存器</h4>
                  <div className="grid grid-cols-2 gap-2">
                    {Object.entries(selectedCrash.registers).map(([k, v]) => (
                      <div key={k} className="bg-cyber-bg rounded px-3 py-2 flex justify-between">
                        <span className="text-xs text-cyber-blue font-mono">{k}</span>
                        <span className="text-xs text-cyber-text font-mono">{v}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* LLM Analysis */}
              {selectedCrash.llm_analysis && (
                <div>
                  <h4 className="text-xs font-semibold text-cyber-muted uppercase tracking-wider mb-2">AI 分析</h4>
                  <div className="bg-cyber-bg rounded-lg p-4">
                    <p className="text-sm text-cyber-text leading-relaxed">{selectedCrash.llm_analysis}</p>
                  </div>
                </div>
              )}

              {/* Root Cause */}
              {selectedCrash.llm_root_cause && (
                <div>
                  <h4 className="text-xs font-semibold text-cyber-muted uppercase tracking-wider mb-2">根因分析</h4>
                  <div className="bg-cyber-border/20 rounded-lg p-4 border-l-2 border-cyber-blue">
                    <p className="text-sm text-cyber-text leading-relaxed">{selectedCrash.llm_root_cause}</p>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="h-full flex items-center justify-center text-center">
              <div className="max-w-xs">
                <AlertTriangle className="w-16 h-16 mx-auto mb-4 text-cyber-dim/30" />
                <h3 className="text-sm font-medium text-cyber-muted">选择一个崩溃查看详情</h3>
                <p className="text-xs text-cyber-dim mt-2">
                  左侧列表展示实时崩溃事件，点击可查看栈回溯、寄存器状态与 AI 分析结果
                </p>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Task Status Bar */}
      <div className="glass-card p-4">
        <div className="flex items-center gap-4">
          <span className="text-xs font-semibold text-cyber-muted uppercase tracking-wider">可用的 VM 池</span>
          <div className="flex gap-1.5">
            {Array.from({ length: stats.vm_pool_available }).map((_, i) => (
              <div
                key={i}
                className={`w-3 h-3 rounded-full ${
                  i < stats.active_tasks ? "bg-cyber-success animate-pulse" : "bg-cyber-border"
                }`}
              />
            ))}
          </div>
          <span className="text-xs text-cyber-dim ml-auto">
            {stats.active_tasks}/{stats.vm_pool_available} 实例运行中
          </span>
        </div>
      </div>
    </div>
  );
}
