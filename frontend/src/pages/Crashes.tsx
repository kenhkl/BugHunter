import { useState, useEffect } from "react";
import { AlertTriangle, Check, X, HelpCircle, Star, Zap } from "lucide-react";
import { listCrashes, classifyCrash, type CrashItem } from "@/lib/api";

const severityColor = (s: string) => {
  switch (s) {
    case "critical": return "border-l-cyber-danger";
    case "high": return "border-l-cyber-warning";
    case "medium": return "border-l-cyber-blue";
    default: return "border-l-cyber-muted";
  }
};

const severityBg = (s: string) => {
  switch (s) {
    case "critical": return "bg-cyber-danger/10 text-cyber-danger";
    case "high": return "bg-cyber-warning/10 text-cyber-warning";
    case "medium": return "bg-cyber-blue/10 text-cyber-blue";
    default: return "bg-cyber-muted/10 text-cyber-muted";
  }
};

const classificationChip = (c: string | null) => {
  switch (c) {
    case "real_vuln": return { text: "真实漏洞", cls: "bg-cyber-success/10 text-cyber-success border-cyber-success/30" };
    case "false_positive": return { text: "误报", cls: "bg-cyber-dim/10 text-cyber-dim border-cyber-dim/30" };
    case "uncertain": return { text: "待分析", cls: "bg-cyber-warning/10 text-cyber-warning border-cyber-warning/30" };
    default: return { text: "未分类", cls: "bg-cyber-muted/10 text-cyber-muted border-cyber-muted/30" };
  }
};

export default function Crashes() {
  const [crashes, setCrashes] = useState<CrashItem[]>([]);
  const [stats, setStats] = useState({ total: 0, classified: 0, unclassified: 0, real_vulns: 0 });
  const [showExpert, setShowExpert] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const load = async () => {
    const res = await listCrashes({ limit: 50, unclassified_only: false });
    setCrashes(res.data.crashes);
    setStats({
      total: res.data.total,
      classified: res.data.classified,
      unclassified: res.data.unclassified,
      real_vulns: res.data.real_vulns,
    });
  };

  useEffect(() => { load(); }, []);
  useEffect(() => {
    const interval = setInterval(load, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleClassify = async (crashId: string, classification: string) => {
    await classifyCrash({
      crash_id: crashId,
      classification,
      exploitability_adjust: 0,
      priority: 1,
    });
    load();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-cyber-text">崩溃分析</h2>
          <p className="text-sm text-cyber-dim mt-1">
            {stats.total} 个崩溃 · {stats.real_vulns} 个确认漏洞 · {stats.unclassified} 个待分类
          </p>
        </div>
        <button
          onClick={() => setShowExpert(!showExpert)}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border transition-all ${
            showExpert
              ? "bg-cyber-warning/10 text-cyber-warning border-cyber-warning/30"
              : "border-cyber-border text-cyber-muted hover:text-cyber-text"
          }`}
        >
          <Zap className="w-4 h-4" />
          专家调试模式
        </button>
      </div>

      {/* Crash Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {crashes.map((crash) => {
          const isExpanded = expandedId === crash.id;
          const severityLabel = crash.severity.toUpperCase();
          const chip = classificationChip(crash.llm_classification);

          return (
            <div
              key={crash.id}
              className={`glass-card border-l-4 ${severityColor(crash.severity)} overflow-hidden transition-all duration-300 hover:border-cyber-blue/30 animate-fade-in`}
            >
              {/* Card Header */}
              <div
                className="p-4 cursor-pointer"
                onClick={() => setExpandedId(isExpanded ? null : crash.id)}
              >
                <div className="flex items-center gap-2 mb-2">
                  <AlertTriangle className={`w-4 h-4 ${severityBg(crash.severity).split(" ")[1]}`} />
                  <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${severityBg(crash.severity)}`}>
                    {severityLabel}
                  </span>
                  <span className={`ml-auto text-xs px-2 py-0.5 rounded-full border ${chip.cls}`}>
                    {chip.text}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-cyber-text truncate">
                  {crash.crash_type || "未知崩溃"}
                </h3>
                <p className="text-xs text-cyber-dim mt-1 truncate">
                  {crash.stack_trace?.[0]?.module ?? "?"} + {crash.stack_trace?.[0]?.offset ?? "?"}
                </p>

                {/* Priority Stars */}
                <div className="flex items-center gap-1 mt-2">
                  {[1, 2, 3].map((i) => (
                    <Star
                      key={i}
                      className={`w-3.5 h-3.5 ${
                        i <= crash.priority ? "text-cyber-warning fill-cyber-warning" : "text-cyber-dim"
                      }`}
                    />
                  ))}
                </div>
              </div>

              {/* Expanded Detail */}
              {isExpanded && (
                <div className="border-t border-cyber-border/50 p-4 space-y-3 animate-slide-up bg-cyber-bg/50">
                  {/* LLM Analysis Summary */}
                  {crash.llm_analysis && (
                    <div className="bg-cyber-border/10 rounded p-3">
                      <p className="text-xs text-cyber-muted mb-1">AI 分析</p>
                      <p className="text-xs text-cyber-text leading-relaxed line-clamp-3">{crash.llm_analysis}</p>
                    </div>
                  )}

                  {/* Exploitability Score */}
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-cyber-dim">可利用性评分</span>
                    <div className="flex items-center gap-2">
                      <div className="w-24 h-1.5 bg-cyber-border rounded-full overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${(crash.exploitability_score + crash.exploitability_adjust) * 10}%`,
                            background: crash.exploitability_score > 7
                              ? "#EF4444"
                              : crash.exploitability_score > 4
                              ? "#F97316"
                              : "#0EA5E9",
                          }}
                        />
                      </div>
                      <span className="text-xs font-mono font-bold text-cyber-text">
                        {crash.exploitability_score + crash.exploitability_adjust}/10
                      </span>
                    </div>
                  </div>

                  {/* Action Buttons */}
                  {!crash.human_classification && (
                    <div className="flex gap-2 pt-2">
                      <button
                        onClick={() => handleClassify(crash.id, "real_vuln")}
                        className="flex-1 flex items-center justify-center gap-1 py-2 bg-cyber-success/10 border border-cyber-success/30 text-cyber-success rounded-lg text-xs font-medium hover:bg-cyber-success/20 transition-colors"
                      >
                        <Check className="w-3.5 h-3.5" /> 真实漏洞
                      </button>
                      <button
                        onClick={() => handleClassify(crash.id, "false_positive")}
                        className="flex-1 flex items-center justify-center gap-1 py-2 bg-cyber-dim/10 border border-cyber-dim/30 text-cyber-dim rounded-lg text-xs font-medium hover:bg-cyber-dim/20 transition-colors"
                      >
                        <X className="w-3.5 h-3.5" /> 误报
                      </button>
                      <button
                        onClick={() => handleClassify(crash.id, "uncertain")}
                        className="flex-1 flex items-center justify-center gap-1 py-2 bg-cyber-warning/10 border border-cyber-warning/30 text-cyber-warning rounded-lg text-xs font-medium hover:bg-cyber-warning/20 transition-colors"
                      >
                        <HelpCircle className="w-3.5 h-3.5" /> 不确定
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}

        {crashes.length === 0 && (
          <div className="col-span-full text-center py-16">
            <AlertTriangle className="w-12 h-12 mx-auto mb-4 text-cyber-dim/30" />
            <p className="text-cyber-muted">暂无崩溃记录</p>
            <p className="text-sm text-cyber-dim mt-1">运行 Fuzz 任务后崩溃将自动出现在这里</p>
          </div>
        )}
      </div>
    </div>
  );
}
