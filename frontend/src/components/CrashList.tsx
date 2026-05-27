import { AlertTriangle } from "lucide-react";
import type { CrashItem } from "@/lib/api";
import { CrashCard } from "./CrashCard";

interface CrashListProps {
  crashes: CrashItem[];
  expandedId: string | null;
  onExpand: (id: string | null) => void;
  onClassify: (crashId: string, classification: string) => void;
}

export function CrashList({ crashes, expandedId, onExpand, onClassify }: CrashListProps) {
  if (crashes.length === 0) {
    return (
      <div className="col-span-full text-center py-16">
        <AlertTriangle className="w-12 h-12 mx-auto mb-4 text-cyber-dim/30" />
        <p className="text-cyber-muted">暂无崩溃记录</p>
        <p className="text-sm text-cyber-dim mt-1">运行 Fuzz 任务后崩溃将自动出现在这里</p>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      {crashes.map((crash) => (
        <CrashCard
          key={crash.id}
          crash={crash}
          isExpanded={expandedId === crash.id}
          onToggle={() => onExpand(expandedId === crash.id ? null : crash.id)}
          onClassify={onClassify}
        />
      ))}
    </div>
  );
}
