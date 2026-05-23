export function StatCard({
  icon: Icon,
  label,
  value,
  trend,
  color = "blue",
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: number | string;
  trend?: string;
  color?: "blue" | "green" | "orange" | "purple";
}) {
  const colorMap = {
    blue: "from-cyber-blue/20 to-cyber-blue/5 border-cyber-blue/30",
    green: "from-cyber-success/20 to-cyber-success/5 border-cyber-success/30",
    orange: "from-cyber-warning/20 to-cyber-warning/5 border-cyber-warning/30",
    purple: "from-cyber-purple/20 to-cyber-purple/5 border-cyber-purple/30",
  };

  const iconColorMap = {
    blue: "text-cyber-blue",
    green: "text-cyber-success",
    orange: "text-cyber-warning",
    purple: "text-cyber-purple",
  };

  return (
    <div className={`glass-card p-5 bg-gradient-to-br ${colorMap[color]} animate-fade-in`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs text-cyber-dim uppercase tracking-wider">{label}</p>
          <p className="text-3xl font-bold text-cyber-text mt-1 animate-count-up">{value}</p>
          {trend && (
            <p className="text-xs text-cyber-muted mt-1">{trend}</p>
          )}
        </div>
        <div className={`p-2.5 rounded-lg bg-cyber-bg/50 ${iconColorMap[color]}`}>
          <Icon className="w-5 h-5" />
        </div>
      </div>
    </div>
  );
}
