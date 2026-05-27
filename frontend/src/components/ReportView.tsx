import { useState } from "react";
import { FileText, Download, ChevronDown, ChevronUp, Check } from "lucide-react";
import { confirmReport, exportReport, type ReportItem } from "@/lib/api";

interface ReportViewProps {
  report: ReportItem;
  isExpanded: boolean;
  onToggle: () => void;
  onRefresh: () => void;
}

export function ReportView({ report, isExpanded, onToggle, onRefresh }: ReportViewProps) {
  const [adjustScore, setAdjustScore] = useState(0);
  const [notes, setNotes] = useState("");

  const statusMap: Record<string, { label: string; cls: string }> = {
    draft: { label: "草稿", cls: "text-cyber-warning bg-cyber-warning/10" },
    confirmed: { label: "已确认", cls: "text-cyber-success bg-cyber-success/10" },
    exported: { label: "已导出", cls: "text-cyber-blue bg-cyber-blue/10" },
  };

  const st = statusMap[report.status] ?? statusMap.draft;
  const scoreColor = report.exploitability_score > 7 ? "#EF4444" : report.exploitability_score > 4 ? "#F97316" : "#0EA5E9";

  return (
    <div className="glass-card overflow-hidden transition-all duration-300">
      <div
        className="p-5 flex items-center gap-4 cursor-pointer hover:bg-cyber-border/10"
        onClick={() => {
          onToggle();
          if (!isExpanded) {
            setAdjustScore(0);
            setNotes("");
          }
        }}
      >
        <div className="w-10 h-10 rounded-lg bg-cyber-blue/10 flex items-center justify-center">
          <FileText className="w-5 h-5 text-cyber-blue" />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-cyber-text truncate">
              {report.title || `漏洞报告 ${report.id.slice(0, 8)}`}
            </h3>
            <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${st.cls}`}>
              {st.label}
            </span>
          </div>
          <p className="text-xs text-cyber-dim mt-1 truncate">
            漏洞 ID: {report.id.slice(0, 12)}... · 创建于 {new Date(report.created_at).toLocaleString()}
          </p>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex flex-col items-center">
            <div className="relative w-12 h-12">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                <circle cx="18" cy="18" r="14" fill="none" stroke="#334155" strokeWidth="3" />
                <circle
                  cx="18" cy="18" r="14" fill="none"
                  stroke={scoreColor} strokeWidth="3"
                  strokeDasharray={`${report.exploitability_score * 8.8} 88`}
                  strokeLinecap="round"
                />
              </svg>
              <span className="absolute inset-0 flex items-center justify-center text-xs font-bold text-cyber-text">
                {report.exploitability_score}
              </span>
            </div>
            <span className="text-[10px] text-cyber-dim mt-0.5">可利用性</span>
          </div>
          {isExpanded ? <ChevronUp className="w-4 h-4 text-cyber-dim" /> : <ChevronDown className="w-4 h-4 text-cyber-dim" />}
        </div>
      </div>

      {isExpanded && (
        <div className="border-t border-cyber-border/50 px-5 py-4 space-y-4 animate-slide-up bg-cyber-bg/30">
          <div className="prose prose-invert prose-sm max-w-none">
            {report.vuln_summary && (
              <div className="mb-4">
                <h4 className="text-xs font-semibold text-cyber-blue uppercase tracking-wider mb-2">漏洞摘要</h4>
                <p className="text-sm text-cyber-text leading-relaxed">{report.vuln_summary}</p>
              </div>
            )}
            {report.reproduce_steps && (
              <div className="mb-4">
                <h4 className="text-xs font-semibold text-cyber-blue uppercase tracking-wider mb-2">复现步骤</h4>
                <pre className="text-xs text-cyber-text bg-cyber-bg rounded-lg p-4 overflow-x-auto font-mono whitespace-pre-wrap">
                  {report.reproduce_steps}
                </pre>
              </div>
            )}
            {report.root_cause && (
              <div className="mb-4 bg-cyber-border/20 rounded-lg p-4 border-l-2 border-cyber-blue">
                <h4 className="text-xs font-semibold text-cyber-blue uppercase tracking-wider mb-2">根因分析</h4>
                <p className="text-sm text-cyber-text leading-relaxed">{report.root_cause}</p>
              </div>
            )}
            {report.fix_suggestion && (
              <div>
                <h4 className="text-xs font-semibold text-cyber-success uppercase tracking-wider mb-2">修复建议</h4>
                <p className="text-sm text-cyber-text leading-relaxed">{report.fix_suggestion}</p>
              </div>
            )}
          </div>

          <div className="border-t border-cyber-border/50 pt-4 space-y-3">
            <div className="flex items-center gap-3">
              <span className="text-xs text-cyber-dim">评分微调</span>
              <button
                onClick={() => setAdjustScore((v) => Math.max(v - 1, -3))}
                className="w-7 h-7 rounded border border-cyber-border text-cyber-muted hover:text-cyber-text flex items-center justify-center"
              >-</button>
              <span className="text-sm font-mono font-bold text-cyber-text min-w-[3ch] text-center">
                {adjustScore > 0 ? `+${adjustScore}` : adjustScore}
              </span>
              <button
                onClick={() => setAdjustScore((v) => Math.min(v + 1, 3))}
                className="w-7 h-7 rounded border border-cyber-border text-cyber-muted hover:text-cyber-text flex items-center justify-center"
              >+</button>
            </div>
            <div>
              <textarea
                className="cyber-input w-full min-h-[60px] resize-y bg-cyber-bg"
                placeholder="补充说明（可选）..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
            </div>
            <div className="flex gap-3">
              <button
                onClick={async () => {
                  await confirmReport(report.id, { exploitability_adjust: adjustScore, notes });
                  onRefresh();
                }}
                className="flex items-center gap-2 px-4 py-2.5 bg-cyber-success hover:bg-cyber-success/80 text-white rounded-lg text-sm font-medium transition-colors"
              >
                <Check className="w-4 h-4" /> 确认并导出最终报告
              </button>
              <button
                onClick={() => exportReport(report.id, { format: "markdown" }).then(onRefresh)}
                className="flex items-center gap-2 px-4 py-2.5 border border-cyber-border text-cyber-muted hover:text-cyber-text rounded-lg text-sm transition-colors"
              >
                <Download className="w-4 h-4" /> 导出 Markdown
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
