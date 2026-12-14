import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import type { AlertStatus, Dataset, Severity } from "./api";

// ---------------------------------------------------------------- routing ---
export function useRoute(): [string, (to: string) => void] {
  const read = () => window.location.hash.replace(/^#/, "") || "/";
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const h = () => setRoute(read());
    window.addEventListener("hashchange", h);
    return () => window.removeEventListener("hashchange", h);
  }, []);
  return [route, (to: string) => { window.location.hash = to; }];
}

// -------------------------------------------------------- dataset context ---
interface Ctx { datasets: Dataset[]; current?: Dataset; setCurrentId: (id: number) => void; refresh: () => Promise<void>; loading: boolean }
export const DatasetContext = createContext<Ctx>({ datasets: [], setCurrentId: () => {}, refresh: async () => {}, loading: true });
export const useDatasets = () => useContext(DatasetContext);

// ------------------------------------------------------------------ hooks ---
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]): { data?: T; error?: string; loading: boolean; reload: () => void } {
  const [state, setState] = useState<{ data?: T; error?: string; loading: boolean }>({ loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    fn().then((data) => live && setState({ data, loading: false }))
      .catch((e: Error) => live && setState({ error: e.message, loading: false }));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { ...state, reload };
}

// ------------------------------------------------------------- formatting ---
export const fmtTime = (ts?: string | null) => (ts ? ts.replace("T", " ").replace(/\.\d{3}Z$/, "Z").replace(/Z$/, "") + " UTC" : "—");
export const fmtNum = (n: number) => n.toLocaleString();
export const STATUS_LABEL: Record<AlertStatus, string> = { new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };
export const SEV_COLOR: Record<Severity, string> = { high: "#ef4444", medium: "#f59e0b", low: "#22c55e", info: "#64748b" };

// ------------------------------------------------------------------ icons ---
const PATHS: Record<string, string> = {
  overview: "M3 13h8V3H3v10Zm0 8h8v-6H3v6Zm10 0h8V11h-8v10Zm0-18v6h8V3h-8Z",
  upload: "M12 16V4m0 0 4 4m-4-4L8 8M4 16v4h16v-4",
  events: "M4 6h16M4 12h16M4 18h10",
  detect: "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6l-8-3Z",
  alert: "M12 9v4m0 4h.01M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z",
  chart: "M4 20V10m6 10V4m6 16v-7m4 7H2",
  report: "M7 3h8l4 4v14H7V3Zm8 0v4h4M10 13h6M10 17h6",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm7.4-3a7.4 7.4 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 0 0-2-1.2L14.5 3h-4l-.4 2.6a7 7 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6a7 7 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 2 1.2l.4 2.6h4l.4-2.6a7 7 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2Z",
  menu: "M4 6h16M4 12h16M4 18h16",
  close: "M6 6l12 12M18 6 6 18",
  download: "M12 4v12m0 0 4-4m-4 4-4-4M4 20h16",
  back: "M15 6l-6 6 6 6",
};
export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={PATHS[name] ?? PATHS.overview} />
    </svg>
  );
}

// ------------------------------------------------------------- components ---
const SEV_CLASS: Record<Severity, string> = {
  high: "bg-red-500/15 text-red-300 border-red-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-green-500/15 text-green-300 border-green-500/40",
  info: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};
export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`inline-block px-2 py-0.5 rounded border text-xs font-semibold uppercase ${SEV_CLASS[severity]}`}>{severity}</span>;
}
const STATUS_CLASS: Record<AlertStatus, string> = {
  new: "bg-blue-500/15 text-blue-300 border-blue-500/40",
  investigating: "bg-purple-500/15 text-purple-300 border-purple-500/40",
  resolved: "bg-green-500/15 text-green-300 border-green-500/40",
  false_positive: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};
export function StatusBadge({ status }: { status: AlertStatus }) {
  return <span className={`inline-block px-2 py-0.5 rounded border text-xs font-medium ${STATUS_CLASS[status]}`}>{STATUS_LABEL[status]}</span>;
}
export function SourceBadge({ source }: { source: "sample" | "upload" }) {
  return source === "sample"
    ? <span className="px-2 py-0.5 rounded border text-xs font-semibold bg-amber-500/10 text-amber-300 border-amber-500/40">SYNTHETIC SAMPLE</span>
    : <span className="px-2 py-0.5 rounded border text-xs font-semibold bg-blue-500/10 text-blue-300 border-blue-500/40">YOUR UPLOAD</span>;
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 mb-5">
      <div>
        <h1 className="text-xl font-semibold text-white">{title}</h1>
        {subtitle && <p className="text-sm text-slate-400 mt-1 max-w-3xl">{subtitle}</p>}
      </div>
      {actions && <div className="flex gap-2 flex-wrap">{actions}</div>}
    </div>
  );
}
export function Card({ title, children, className = "", right }: { title?: string; children: ReactNode; className?: string; right?: ReactNode }) {
  return (
    <section className={`card card-pad ${className}`}>
      {(title || right) && <div className="flex items-center justify-between mb-3"><h2 className="h-title">{title}</h2>{right}</div>}
      {children}
    </section>
  );
}
export function Stat({ label, value, tone, hint }: { label: string; value: ReactNode; tone?: string; hint?: string }) {
  return (
    <div className="card card-pad">
      <div className="h-title">{label}</div>
      <div className={`text-3xl font-semibold mt-1 ${tone ?? "text-white"}`}>{value}</div>
      {hint && <div className="text-xs text-slate-500 mt-1">{hint}</div>}
    </div>
  );
}
export function Loading({ text = "Loading…" }: { text?: string }) {
  return <div className="text-sm text-slate-400 py-8 text-center">{text}</div>;
}
export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="card card-pad border-red-900 text-red-300 text-sm flex items-center justify-between gap-3">
      <span>{message}</span>
      {onRetry && <button className="btn" onClick={onRetry}>Retry</button>}
    </div>
  );
}
export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="card card-pad text-center py-10">
      <div className="text-slate-200 font-medium">{title}</div>
      {children && <div className="text-sm text-slate-400 mt-2">{children}</div>}
    </div>
  );
}
export function NoDataset() {
  return (
    <Empty title="No dataset loaded yet">
      Go to <a className="text-accent underline" href="#/upload">Log Upload &amp; Parsing</a> to load a synthetic sample dataset or upload your own CSV/JSON log.
    </Empty>
  );
}
export function Pagination({ page, pages, total, onPage }: { page: number; pages: number; total: number; onPage: (p: number) => void }) {
  return (
    <div className="flex items-center justify-between gap-3 px-3 py-2 border-t border-line text-sm text-slate-400">
      <span>{fmtNum(total)} result{total === 1 ? "" : "s"}</span>
      <div className="flex items-center gap-2">
        <button className="btn" disabled={page <= 1} onClick={() => onPage(page - 1)}>Prev</button>
        <span>Page {page} of {pages}</span>
        <button className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}
export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="flex flex-col gap-1 text-xs text-slate-400">{label}{children}</label>;
}
export function KV({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[130px_1fr] gap-3 py-1.5 border-t border-line first:border-t-0 text-sm">
      <div className="text-slate-400">{label}</div><div className="break-words min-w-0">{children ?? "—"}</div>
    </div>
  );
}
export const chartTooltip = {
  contentStyle: { background: "#0c1324", border: "1px solid #233253", borderRadius: 6, fontSize: 12, color: "#e2e8f0" },
  labelStyle: { color: "#94a3b8" },
  itemStyle: { color: "#e2e8f0" },
  cursor: { fill: "rgba(59,130,246,0.08)" },
};
