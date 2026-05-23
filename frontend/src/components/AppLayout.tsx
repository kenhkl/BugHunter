import { NavLink, Outlet } from "react-router-dom";
import {
  Bug,
  LayoutDashboard,
  ListTodo,
  AlertTriangle,
  FileText,
  Settings,
  Bell,
} from "lucide-react";

const navItems = [
  { to: "/", icon: LayoutDashboard, label: "仪表盘" },
  { to: "/tasks", icon: ListTodo, label: "任务" },
  { to: "/crashes", icon: AlertTriangle, label: "崩溃分析" },
  { to: "/reports", icon: FileText, label: "报告" },
  { to: "/settings", icon: Settings, label: "设置" },
];

export default function AppLayout() {
  return (
    <div className="min-h-screen bg-cyber-bg flex">
      {/* Sidebar */}
      <aside className="fixed left-0 top-0 h-full w-60 bg-cyber-surface/60 backdrop-blur-glass border-r border-cyber-border flex flex-col z-50">
        {/* Logo */}
        <div className="p-5 border-b border-cyber-border">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-cyber-blue to-cyber-blue-dark flex items-center justify-center shadow-lg shadow-cyber-blue/20">
              <Bug className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="text-lg font-bold neon-text">BugHunter</h1>
              <p className="text-xs text-cyber-dim">AI-Powered Fuzzing</p>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              className={({ isActive }) =>
                `flex items-center gap-3 px-4 py-2.5 rounded-lg text-sm font-medium transition-all duration-200 ${
                  isActive
                    ? "bg-cyber-blue/10 text-cyber-blue border border-cyber-blue/20 shadow-sm shadow-cyber-blue/10"
                    : "text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/30"
                }`
              }
            >
              <item.icon className="w-5 h-5" />
              {item.label}
            </NavLink>
          ))}
        </nav>

        {/* Footer */}
        <div className="p-4 border-t border-cyber-border">
          <div className="flex items-center justify-between text-xs text-cyber-dim">
            <span>v0.1.0-alpha</span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-cyber-success animate-pulse" />
              Online
            </span>
          </div>
        </div>
      </aside>

      {/* Main */}
      <div className="ml-60 flex-1 flex flex-col min-h-screen">
        {/* Top Bar */}
        <header className="sticky top-0 z-40 h-16 bg-cyber-bg/80 backdrop-blur-glass border-b border-cyber-border flex items-center justify-between px-8">
          <div>
            <h2 className="text-lg font-semibold text-cyber-text">操作系统漏洞挖掘平台</h2>
          </div>
          <div className="flex items-center gap-4">
            <button className="relative p-2 rounded-lg hover:bg-cyber-border/50 transition-colors">
              <Bell className="w-5 h-5 text-cyber-muted" />
              <span className="absolute top-1 right-1 w-2.5 h-2.5 bg-cyber-danger rounded-full border-2 border-cyber-bg" />
            </button>
            <div className="w-8 h-8 rounded-full bg-gradient-to-br from-cyber-blue to-cyber-purple flex items-center justify-center text-white text-xs font-bold">
              OP
            </div>
          </div>
        </header>

        {/* Content */}
        <main className="flex-1 p-8 overflow-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
