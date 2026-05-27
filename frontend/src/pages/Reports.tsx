import { useState, useEffect } from "react";
import { FileText } from "lucide-react";
import { listReports, type ReportItem } from "@/lib/api";
import { ReportView } from "@/components/ReportView";

export default function Reports() {
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [stats, setStats] = useState({ total: 0, drafts: 0, confirmed: 0, exported: 0 });
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const load = async () => {
    const res = await listReports();
    setReports(res.data.reports);
    setStats({
      total: res.data.total,
      drafts: res.data.drafts,
      confirmed: res.data.confirmed,
      exported: res.data.exported,
    });
  };

  useEffect(() => { load(); }, []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-cyber-text">报告中心</h2>
          <p className="text-sm text-cyber-dim mt-1">
            {stats.total} 份报告 · {stats.drafts} 份草稿 · {stats.confirmed} 份已确认 · {stats.exported} 份已导出
          </p>
        </div>
      </div>

      <div className="space-y-4">
        {reports.map((report) => (
          <ReportView
            key={report.id}
            report={report}
            isExpanded={expandedId === report.id}
            onToggle={() => setExpandedId(expandedId === report.id ? null : report.id)}
            onRefresh={() => { load(); setExpandedId(null); }}
          />
        ))}

        {reports.length === 0 && (
          <div className="text-center py-16">
            <FileText className="w-12 h-12 mx-auto mb-4 text-cyber-dim/30" />
            <p className="text-cyber-muted">暂无报告</p>
            <p className="text-sm text-cyber-dim mt-1">崩溃经 AI 分析后将自动生成报告</p>
          </div>
        )}
      </div>
    </div>
  );
}
