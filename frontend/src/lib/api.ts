import axios from "axios";

const api = axios.create({
  baseURL: "/api",
  timeout: 30000,
  headers: { "Content-Type": "application/json" },
});

export interface Task {
  id: string;
  target_os: string;
  target_kernel_version: string | null;
  scopes: string | null;
  duration_hours: number;
  status: string;
  vm_count: number;
  crash_count: number;
  coverage_percent: number | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface TaskListResponse {
  tasks: Task[];
  total: number;
  running: number;
  completed: number;
}

export interface CrashItem {
  id: string;
  task_id: string;
  vm_id: string;
  target_os: string;
  crash_type: string | null;
  stack_trace: { module: string; offset: string; symbol?: string }[];
  stack_hash: string;
  registers: Record<string, string> | null;
  crash_address: string | null;
  severity: string;
  llm_classification: string | null;
  human_classification: string | null;
  exploitability_score: number;
  exploitability_adjust: number;
  llm_root_cause: string | null;
  llm_analysis: string | null;
  llm_fix_suggestion: string | null;
  artifact_url: string | null;
  priority: number;
  notes: string | null;
  duplicate_of: string | null;
  created_at: string;
  confirmed_at: string | null;
}

export interface CrashListResponse {
  crashes: CrashItem[];
  total: number;
  classified: number;
  unclassified: number;
  real_vulns: number;
}

export interface ReportItem {
  id: string;
  crash_id: string;
  task_id: string;
  title: string | null;
  vuln_summary: string | null;
  reproduce_steps: string | null;
  root_cause: string | null;
  fix_suggestion: string | null;
  exploitability_score: number;
  cvss_score: number | null;
  status: string;
  confirmed_by: string | null;
  exported: boolean;
  export_format: string | null;
  created_at: string;
  confirmed_at: string | null;
  exported_at: string | null;
}

export interface ReportListResponse {
  reports: ReportItem[];
  total: number;
  drafts: number;
  confirmed: number;
  exported: number;
}

export interface StatsResponse {
  active_tasks: number;
  total_crashes: number;
  high_severity_crashes: number;
  total_reports: number;
  vm_pool_available: number;
}

// Tasks
export const createTask = (data: {
  target_os: string;
  target_kernel_version?: string;
  scopes: string[];
  duration_hours: number;
  vm_count: number;
}) => api.post<Task>("/tasks", data);

export const listTasks = (params?: { status?: string; limit?: number; offset?: number }) =>
  api.get<TaskListResponse>("/tasks", { params });

export const getTask = (id: string) => api.get<Task>(`/tasks/${id}`);

export const stopTask = (id: string) => api.post(`/tasks/${id}/stop`);

export const deleteTask = (id: string) => api.delete(`/tasks/${id}`);

// Crashes
export const listCrashes = (params?: {
  task_id?: string;
  limit?: number;
  offset?: number;
  unclassified_only?: boolean;
}) => api.get<CrashListResponse>("/crashes", { params });

export const getCrash = (id: string) => api.get<CrashItem>(`/crashes/${id}`);

export const classifyCrash = (data: {
  crash_id: string;
  classification: string;
  exploitability_adjust: number;
  priority: number;
  notes?: string;
}) => api.post<CrashItem>("/crashes/classify", data);

// Reports
export const listReports = (params?: { task_id?: string; status?: string; limit?: number; offset?: number }) =>
  api.get<ReportListResponse>("/reports", { params });

export const getReport = (id: string) => api.get<ReportItem>(`/reports/${id}`);

export const confirmReport = (id: string, data: { exploitability_adjust: number; notes?: string }) =>
  api.post<ReportItem>(`/reports/${id}/confirm`, data);

export const exportReport = (id: string, data: { format: string }) =>
  api.post<ReportItem>(`/reports/${id}/export`, data);

// Stats
export const getStats = () => api.get<StatsResponse>("/stats");

// Health
export const healthCheck = () => api.get("/health");
