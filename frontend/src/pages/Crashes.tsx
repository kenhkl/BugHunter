import { useState, useEffect } from "react";
import { Zap } from "lucide-react";
import { listCrashes, classifyCrash, type CrashItem } from "@/lib/api";
import { CrashList } from "@/components/CrashList";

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

      <CrashList
        crashes={crashes}
        expandedId={expandedId}
        onExpand={setExpandedId}
        onClassify={handleClassify}
      />
    </div>
  );
}
