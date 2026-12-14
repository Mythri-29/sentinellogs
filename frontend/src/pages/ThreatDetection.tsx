import { useState } from "react";
import { api } from "../api";
import { Card, ErrorBox, Loading, NoDataset, PageHeader, SeverityBadge, StatusBadge, useAsync, useDatasets } from "../ui";

export default function ThreatDetection() {
  const { current, refresh } = useDatasets();
  const rules = useAsync(() => api.rules(), []);
  const alerts = useAsync(() => (current ? api.alerts({ dataset_id: current.id, page_size: 100 }) : Promise.resolve(undefined)), [current?.id]);
  const stats = useAsync(() => (current ? api.overview(current.id) : Promise.resolve(undefined)), [current?.id, alerts.data?.total]);
  const [running, setRunning] = useState(false);
  const [msg, setMsg] = useState<string | undefined>();
  const [err, setErr] = useState<string | undefined>();
  const [open, setOpen] = useState<string | null>(null);

  if (!current) return <><PageHeader title="Threat Detection" /><NoDataset /></>;
  async function run() {
    setRunning(true); setErr(undefined); setMsg(undefined);
    try {
      const r = await api.runDetection(current!.id);
      setMsg(`Detection finished: ${r.alerts} alert(s). Existing status and notes were kept.`);
      alerts.reload(); await refresh();
    } catch (e) { setErr((e as Error).message); } finally { setRunning(false); }
  }
  const count = (id: string) => stats.data?.rule_stats.find((r) => r.rule_id === id)?.alerts ?? 0;

  return (
    <>
      <PageHeader title="Threat Detection" subtitle="Four explainable, rule-based detections. Each alert records the events that triggered it, the time window, the entities involved and why it received its severity."
        actions={<button className="btn btn-primary" disabled={running} onClick={() => void run()}>{running ? "Running…" : "Run detection rules"}</button>} />
      {msg && <div className="card card-pad border-green-900 text-green-300 text-sm mb-4">{msg}</div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}

      {rules.loading && <Loading />}
      {rules.error && <ErrorBox message={rules.error} onRetry={rules.reload} />}
      <div className="grid md:grid-cols-2 gap-4 mb-4">
        {rules.data?.rules.map((r) => (
          <Card key={r.id} title={`${r.id} · ${r.mitre}`} right={<span className="text-sm font-semibold text-white">{count(r.id)} alert(s)</span>}>
            <h3 className="text-white font-medium">{r.name}</h3>
            <p className="text-sm text-slate-400 mt-1">{r.description}</p>
            <button className="text-xs text-accent mt-3" onClick={() => setOpen(open === r.id ? null : r.id)}>{open === r.id ? "Hide logic" : "Show logic and severity"}</button>
            {open === r.id && (
              <div className="mt-3 text-sm space-y-3">
                <div><div className="h-title mb-1">Logic</div><ol className="list-decimal ml-5 space-y-1 text-slate-300">{r.logic.map((l) => <li key={l}>{l}</li>)}</ol></div>
                <div><div className="h-title mb-1">Severity</div><ul className="list-disc ml-5 space-y-1 text-slate-300">{r.severity_logic.map((l) => <li key={l}>{l}</li>)}</ul></div>
                <div><div className="h-title mb-1">Needs</div><p className="text-slate-400">{r.data_required.join(" · ")}</p></div>
              </div>
            )}
          </Card>
        ))}
      </div>

      <Card title="Triggered alerts">
        {alerts.loading && !alerts.data && <Loading />}
        {alerts.data && alerts.data.items.length === 0 && <p className="text-sm text-slate-400">No alerts for this dataset with the current rules and thresholds.</p>}
        {alerts.data && alerts.data.items.length > 0 && (
          <div className="overflow-x-auto"><table className="w-full">
            <thead><tr><th className="th">Severity</th><th className="th">Rule</th><th className="th">Alert</th><th className="th">Window (UTC)</th><th className="th">Entities</th><th className="th">Events</th><th className="th">Status</th></tr></thead>
            <tbody>{alerts.data.items.map((a) => (
              <tr key={a.id} className="row cursor-pointer" onClick={() => { window.location.hash = `/alerts/${a.id}`; }}>
                <td className="td"><SeverityBadge severity={a.severity} /></td><td className="td text-slate-400">{a.rule_id}</td>
                <td className="td"><a className="text-accent hover:underline" href={`#/alerts/${a.id}`}>{a.title}</a>{a.stale && <span className="ml-2 text-xs text-amber-300">(no longer produced)</span>}</td>
                <td className="td text-xs font-mono whitespace-nowrap">{a.first_ts.slice(11, 19)} – {a.last_ts.slice(11, 19)}<div className="text-slate-500">{a.first_ts.slice(0, 10)}</div></td>
                <td className="td text-xs">{a.username ?? "—"}<div className="text-slate-500 font-mono">{a.source_ip ?? a.hostname ?? ""}</div></td>
                <td className="td">{a.event_count}</td><td className="td"><StatusBadge status={a.status} /></td>
              </tr>))}</tbody>
          </table></div>
        )}
      </Card>
    </>
  );
}
