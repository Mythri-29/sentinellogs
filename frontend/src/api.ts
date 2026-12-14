// Typed client for the local SentinelLogs API. Everything stays on 127.0.0.1.

export type Severity = "info" | "low" | "medium" | "high";
export type AlertStatus = "new" | "investigating" | "resolved" | "false_positive";

export interface Dataset {
  id: number; name: string; source: "sample" | "upload"; filename: string | null; fmt: string | null;
  description: string | null; created_at: string; total_records: number; valid_records: number;
  rejected_records: number; event_count: number; alert_count: number; report: IngestReport;
}
export interface IngestReport {
  total_records: number; valid_records: number; rejected_records: number; malformed_lines: number;
  rejection_reasons: Record<string, number>; rejected_samples: { row: number; reasons: string[] }[];
  warnings: Record<string, number>; missing_fields: Record<string, number>; duplicate_records: number;
  columns_detected: string[]; field_mapping: Record<string, string>;
  time_range: { first: string; last: string } | null; notes: string[];
}
export interface EventRow {
  id: number; dataset_id: number; ts: string; event_id: number; username: string | null; target_user: string | null;
  source_ip: string | null; hostname: string | null; event_type: string | null; process_name: string | null;
  parent_process: string | null; command_line: string | null; status: string | null; group_name: string | null;
  severity: Severity; base_severity: Severity; source_row: number | null;
}
export interface EventDetail extends EventRow { raw: string; raw_parsed: unknown }
export interface Page<T> { items: T[]; total: number; page: number; page_size: number; pages: number }
export interface AlertRow {
  id: number; dataset_id: number; rule_id: string; rule_name: string; title: string; severity: Severity;
  severity_reason: string; first_ts: string; last_ts: string; username: string | null; hostname: string | null;
  source_ip: string | null; status: AlertStatus; notes: string; stale: boolean; event_count: number;
  created_at: string; updated_at: string;
}
export interface AlertFull extends AlertRow {
  entities: { usernames?: string[]; source_ips?: string[]; hostnames?: string[]; groups?: string[]; processes?: string[] };
  event_ids: number[]; evidence: string[]; explanation: string; recommendations: string[];
  metrics: Record<string, unknown>;
}
export interface TimelineItem {
  id: number; ts: string; event_id: number; event_type: string | null; username: string | null;
  source_ip: string | null; hostname: string | null; severity: Severity; is_trigger: boolean; summary: string;
}
export interface RuleInfo {
  id: string; name: string; mitre: string; description: string; data_required: string[];
  logic: string[]; severity_logic: string[];
}
export interface AlertDetail {
  alert: AlertFull; rule: RuleInfo | null; events: EventDetail[]; timeline: TimelineItem[];
  context_minutes: number; dataset: Dataset;
}
export interface SeriesPoint { t: string; total: number; failures?: number; successes?: number }
export interface Series { bucket: string; points: SeriesPoint[] }
export interface NameCount { name: string; count: number }
export interface RuleStat { rule_id: string; name: string; alerts: number; high: number; medium: number; low: number; open: number }
export interface Overview {
  empty?: boolean;
  dataset: { id: number; name: string; source: "sample" | "upload"; filename: string; created_at: string; description: string };
  totals: { events: number; alerts: number; high_alerts: number; alerts_triaged: number; hosts: number; users: number };
  severity_distribution: { severity: Severity; count: number }[];
  alerts_by_severity: { severity: Severity; count: number }[];
  activity: Series; top_event_types: NameCount[]; recent_alerts: AlertRow[]; rule_stats: RuleStat[];
}
export interface Patterns {
  empty?: boolean;
  logon_activity: Series; logon_summary: { success: number; failure: number; failure_rate: number | null };
  top_failed_users: NameCount[]; top_failed_sources: NameCount[]; events_by_hour: { hour: number; count: number }[];
  top_hosts: NameCount[]; top_processes: NameCount[]; event_id_counts: NameCount[];
}
export interface Sample { key: string; title: string; description: string; filename: string; available: boolean; loaded_dataset_id: number | null }
export interface DetectionConfig {
  failed_login_threshold: number; failed_login_window_minutes: number; failed_login_high_count: number;
  spray_min_accounts: number; success_after_failure_minutes: number; process_group_minutes: number;
  account_correlation_minutes: number; privileged_groups: string[]; office_parents: string[]; shell_children: string[];
  suspicious_processes: { name: string; severity: string; description: string }[];
  command_patterns: { id: string; name: string; severity: string; regex: string; description: string }[];
}
export interface Facets {
  event_ids: { event_id: number; event_type: string; count: number }[]; event_types: string[]; hostnames: string[];
  time_range: { first: string | null; last: string | null };
}

export class ApiError extends Error {}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError("Cannot reach the SentinelLogs backend. Is it running on http://127.0.0.1:8000 ?");
  }
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") msg = body.detail;
      else if (Array.isArray(body.detail)) msg = body.detail.map((d: { msg: string }) => d.msg).join("; ");
    } catch { /* keep default */ }
    throw new ApiError(msg);
  }
  return (await res.json()) as T;
}

const qs = (params: Record<string, string | number | undefined | null>): string => {
  const u = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== "") u.set(k, String(v)); });
  const s = u.toString();
  return s ? `?${s}` : "";
};
const json = (method: string, body: unknown): RequestInit => ({
  method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});

export const api = {
  samples: () => request<Sample[]>("/api/samples"),
  loadSample: (key: string) => request<{ dataset: Dataset; already_loaded: boolean }>(`/api/samples/${encodeURIComponent(key)}/load`, { method: "POST" }),
  datasets: () => request<Dataset[]>("/api/datasets"),
  upload: (file: File, name?: string) => {
    const fd = new FormData();
    fd.append("file", file);
    if (name) fd.append("name", name);
    return request<{ dataset: Dataset; detection: { alerts: number } }>("/api/datasets/upload", { method: "POST", body: fd });
  },
  deleteDataset: (id: number) => request<{ deleted: number }>(`/api/datasets/${id}`, { method: "DELETE" }),
  events: (p: Record<string, string | number | undefined | null>) => request<Page<EventRow>>(`/api/events${qs(p)}`),
  facets: (dataset_id?: number) => request<Facets>(`/api/events/facets${qs({ dataset_id })}`),
  event: (id: number) => request<EventDetail>(`/api/events/${id}`),
  runDetection: (dataset_id?: number) => request<{ alerts: number; by_rule: Record<string, number> }>("/api/detection/run", json("POST", { dataset_id })),
  rules: () => request<{ rules: RuleInfo[]; config: DetectionConfig }>("/api/rules"),
  alerts: (p: Record<string, string | number | undefined | null>) => request<Page<AlertRow>>(`/api/alerts${qs(p)}`),
  alert: (id: number) => request<AlertDetail>(`/api/alerts/${id}`),
  patchAlert: (id: number, body: { status?: AlertStatus; notes?: string }) => request<AlertFull>(`/api/alerts/${id}`, json("PATCH", body)),
  overview: (dataset_id?: number) => request<Overview>(`/api/analytics/overview${qs({ dataset_id })}`),
  patterns: (dataset_id?: number) => request<Patterns>(`/api/analytics/patterns${qs({ dataset_id })}`),
  settings: () => request<{ detection: DetectionConfig; max_upload_mb: number; max_events: number; allowed_extensions: string[]; database_path: string }>("/api/settings"),
  saveDetection: (cfg: Partial<DetectionConfig>) => request<DetectionConfig>("/api/settings/detection", json("PUT", cfg)),
  resetDetection: () => request<DetectionConfig>("/api/settings/detection/reset", { method: "POST" }),
  alertReportUrl: (id: number) => `/api/reports/alert/${id}`,
  summaryReportUrl: (dataset_id?: number) => `/api/reports/summary${qs({ dataset_id })}`,
};
