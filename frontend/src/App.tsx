import { useCallback, useEffect, useState } from "react";
import { api, Dataset } from "./api";
import { DatasetContext, Icon, SourceBadge, useRoute } from "./ui";
import Overview from "./pages/Overview";
import LogUpload from "./pages/LogUpload";
import EventExplorer from "./pages/EventExplorer";
import ThreatDetection from "./pages/ThreatDetection";
import { AlertQueue, AlertInvestigation } from "./pages/Alerts";
import Analytics from "./pages/Analytics";
import Reports from "./pages/Reports";
import Settings from "./pages/Settings";

const NAV = [
  { to: "/", label: "Overview", icon: "overview" },
  { to: "/upload", label: "Log Upload & Parsing", icon: "upload" },
  { to: "/events", label: "Event Explorer", icon: "events" },
  { to: "/detection", label: "Threat Detection", icon: "detect" },
  { to: "/alerts", label: "Alert Investigation", icon: "alert" },
  { to: "/analytics", label: "Security Analytics", icon: "chart" },
  { to: "/reports", label: "Incident Reports", icon: "report" },
  { to: "/settings", label: "Settings", icon: "settings" },
];

export default function App() {
  const [route, go] = useRoute();
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [currentId, setCurrentId] = useState<number | undefined>();
  const [loading, setLoading] = useState(true);
  const [collapsed, setCollapsed] = useState(() => window.matchMedia("(max-width: 1023px)").matches);
  const [backendError, setBackendError] = useState<string | undefined>();

  const refresh = useCallback(async () => {
    try {
      const list = await api.datasets();
      setDatasets(list);
      setCurrentId((id) => (id !== undefined && list.some((d) => d.id === id) ? id : list[0]?.id));
      setBackendError(undefined);
    } catch (e) {
      setBackendError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  const current = datasets.find((d) => d.id === currentId);
  const path = route.split("?")[0];
  const alertMatch = path.match(/^\/alerts\/(\d+)$/);

  let page;
  if (alertMatch) page = <AlertInvestigation id={Number(alertMatch[1])} />;
  else if (path === "/upload") page = <LogUpload />;
  else if (path === "/events") page = <EventExplorer />;
  else if (path === "/detection") page = <ThreatDetection />;
  else if (path === "/alerts") page = <AlertQueue />;
  else if (path === "/analytics") page = <Analytics />;
  else if (path === "/reports") page = <Reports />;
  else if (path === "/settings") page = <Settings />;
  else page = <Overview />;

  const active = (to: string) => (to === "/" ? path === "/" : path === to || path.startsWith(to + "/"));

  return (
    <DatasetContext.Provider value={{ datasets, current, setCurrentId, refresh, loading }}>
      <div className="flex h-full">
        <aside className={`${collapsed ? "w-14" : "w-60"} shrink-0 bg-ink-900 border-r border-line flex flex-col transition-all`}>
          <div className="h-14 flex items-center gap-2 px-3 border-b border-line">
            <button className="text-slate-300 hover:text-white p-1" onClick={() => setCollapsed(!collapsed)} aria-label="Toggle navigation">
              <Icon name="menu" />
            </button>
            {!collapsed && (
              <div className="leading-tight">
                <div className="text-sm font-bold tracking-widest text-white">SENTINEL<span className="text-accent">LOGS</span></div>
                <div className="text-[10px] uppercase tracking-wider text-slate-500">Local lab</div>
              </div>
            )}
          </div>
          <nav className="flex-1 py-2 overflow-y-auto">
            {NAV.map((n) => (
              <a key={n.to} href={`#${n.to}`} title={n.label}
                className={`flex items-center gap-3 mx-2 my-0.5 px-2.5 py-2 rounded-md text-sm ${active(n.to) ? "bg-accent-soft text-white" : "text-slate-400 hover:bg-ink-700 hover:text-slate-100"}`}>
                <Icon name={n.icon} />{!collapsed && <span className="truncate">{n.label}</span>}
              </a>
            ))}
          </nav>
          {!collapsed && <div className="p-3 text-[11px] text-slate-500 border-t border-line">Runs locally. Logs never leave this machine.</div>}
        </aside>

        <div className="flex-1 min-w-0 flex flex-col">
          <header className="h-14 shrink-0 border-b border-line bg-ink-900 flex items-center justify-between gap-3 px-4">
            <div className="flex items-center gap-2 min-w-0">
              <span className="text-xs text-slate-500 hidden sm:inline">Dataset</span>
              <select className="input max-w-[16rem] sm:max-w-md truncate" value={currentId ?? ""} onChange={(e) => setCurrentId(Number(e.target.value))} disabled={!datasets.length}>
                {!datasets.length && <option value="">No dataset loaded</option>}
                {datasets.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
              </select>
              {current && <SourceBadge source={current.source} />}
            </div>
            <button className="btn" onClick={() => go("/upload")}><Icon name="upload" size={16} />Load data</button>
          </header>
          {current?.source === "sample" && (
            <div className="bg-amber-500/10 border-b border-amber-500/30 text-amber-200 text-xs px-4 py-1.5">
              You are viewing synthetic sample data created for learning. These are not real attacks.
            </div>
          )}
          <main className="flex-1 overflow-y-auto p-4 md:p-6">
            {backendError ? (
              <div className="card card-pad border-red-900 text-red-300 text-sm">
                {backendError}
                <button className="btn ml-3" onClick={() => void refresh()}>Retry</button>
              </div>
            ) : (
              <div key={`${currentId}-${path}`}>{page}</div>
            )}
          </main>
        </div>
      </div>
    </DatasetContext.Provider>
  );
}
