import { useEffect, useState } from "react";
import { AlertStatus, api } from "../api";
import { Card, ErrorBox, fmtTime, Icon, KV, Loading, NoDataset, PageHeader, Pagination, SeverityBadge, STATUS_LABEL, StatusBadge, useAsync, useDatasets } from "../ui";
import { EventDrawer } from "./EventExplorer";

export function AlertQueue() {
  const { current } = useDatasets();
  const [f, setF] = useState({ severity: "", status: "", rule_id: "", q: "" });
  const [page, setPage] = useState(1);
  const list = useAsync(() => (current ? api.alerts({ dataset_id: current.id, ...f, page, page_size: 25 }) : Promise.resolve(undefined)), [current?.id, f, page]);
  useEffect(() => setPage(1), [f]);
  if (!current) return <><PageHeader title="Alert Investigation" /><NoDataset /></>;
  const sel = (k: keyof typeof f, opts: [string, string][], label: string) => (
    <select className="input" aria-label={label} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })}>
      <option value="">{label}</option>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
  return (
    <>
      <PageHeader title="Alert Investigation" subtitle="Your alert queue, highest severity first. Open an alert to review the evidence, timeline and recommended steps." />
      <div className="flex flex-wrap gap-2 mb-4">
        <input className="input w-56" placeholder="Search title, user, IP, host" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} />
        {sel("severity", [["high", "High"], ["medium", "Medium"], ["low", "Low"]], "All severities")}
        {sel("status", Object.entries(STATUS_LABEL), "All statuses")}
        {sel("rule_id", [["R001", "R001 Failed logins"], ["R002", "R002 Success after failures"], ["R003", "R003 Suspicious process"], ["R004", "R004 Account changes"]], "All rules")}
      </div>
      {list.error && <ErrorBox message={list.error} onRetry={list.reload} />}
      <div className="card overflow-hidden">
        <div className="overflow-x-auto"><table className="w-full min-w-[800px]">
          <thead><tr><th className="th">Severity</th><th className="th">Alert</th><th className="th">First seen (UTC)</th><th className="th">User</th><th className="th">Source / host</th><th className="th">Status</th></tr></thead>
          <tbody>{list.data?.items.map((a) => (
            <tr key={a.id} className="row cursor-pointer" onClick={() => { window.location.hash = `/alerts/${a.id}`; }}>
              <td className="td"><SeverityBadge severity={a.severity} /></td>
              <td className="td"><a className="text-accent hover:underline" href={`#/alerts/${a.id}`}>{a.title}</a><div className="text-xs text-slate-500">{a.rule_id} · {a.event_count} events{a.stale ? " · no longer produced by current rules" : ""}</div></td>
              <td className="td whitespace-nowrap font-mono text-xs">{a.first_ts.replace("T", " ").slice(0, 19)}</td>
              <td className="td">{a.username ?? "—"}</td><td className="td text-xs font-mono">{a.source_ip ?? a.hostname ?? "—"}</td>
              <td className="td"><StatusBadge status={a.status} /></td>
            </tr>))}</tbody>
        </table></div>
        {list.loading && !list.data && <Loading />}
        {list.data && list.data.items.length === 0 && <div className="p-6 text-center text-sm text-slate-400">No alerts match.</div>}
        {list.data && <Pagination page={list.data.page} pages={list.data.pages} total={list.data.total} onPage={setPage} />}
      </div>
    </>
  );
}

export function AlertInvestigation({ id }: { id: number }) {
  const { data, error, loading, reload } = useAsync(() => api.alert(id), [id]);
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState<AlertStatus>("new");
  const [saved, setSaved] = useState<string | undefined>();
  const [saveErr, setSaveErr] = useState<string | undefined>();
  const [ev, setEv] = useState<number | null>(null);
  useEffect(() => { if (data) { setNotes(data.alert.notes); setStatus(data.alert.status); } }, [data]);

  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (loading || !data) return <Loading />;
  const { alert: a, rule, timeline, events } = data;
  const dirty = notes !== a.notes || status !== a.status;

  async function save() {
    setSaveErr(undefined); setSaved(undefined);
    try { await api.patchAlert(id, { status, notes }); setSaved("Saved to the local database."); reload(); } catch (e) { setSaveErr((e as Error).message); }
  }

  return (
    <>
      <a href="#/alerts" className="inline-flex items-center gap-1 text-sm text-slate-400 hover:text-white mb-3"><Icon name="back" size={14} />Back to alerts</a>
      <PageHeader title={a.title} subtitle={`${a.rule_id} · ${a.rule_name}`}
        actions={<><SeverityBadge severity={a.severity} /><StatusBadge status={a.status} /><a className="btn" href={api.alertReportUrl(id)}><Icon name="download" size={16} />PDF report</a></>} />
      {data.dataset.source === "sample" && <div className="card card-pad border-amber-500/40 text-amber-200 text-sm mb-4">This alert was generated from synthetic sample data. It does not describe a real attack.</div>}
      {a.stale && <div className="card card-pad border-amber-500/40 text-amber-200 text-sm mb-4">The current rules/settings no longer produce this alert. It is kept because you already worked on it.</div>}

      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <div className="lg:col-span-2 space-y-4">
          <Card title="Detection evidence">
            <ul className="list-disc ml-5 space-y-1 text-sm">{a.evidence.map((e) => <li key={e} className="break-words">{e}</li>)}</ul>
          </Card>
          <Card title="Analyst interpretation"><p className="text-sm leading-relaxed text-slate-300">{a.explanation}</p></Card>
          <Card title="Why this severity"><div className="flex items-start gap-3"><SeverityBadge severity={a.severity} /><p className="text-sm text-slate-300">{a.severity_reason}</p></div></Card>
          <Card title="Recommended next steps"><ol className="list-decimal ml-5 space-y-1.5 text-sm text-slate-300">{a.recommendations.map((r) => <li key={r}>{r}</li>)}</ol></Card>
        </div>
        <div className="space-y-4">
          <Card title="Alert details">
            <KV label="Rule">{a.rule_id} – {a.rule_name}</KV>
            <KV label="First event">{fmtTime(a.first_ts)}</KV><KV label="Last event">{fmtTime(a.last_ts)}</KV>
            <KV label="Username">{a.entities.usernames?.join(", ") || null}</KV>
            <KV label="Source IP">{a.entities.source_ips?.join(", ") || null}</KV>
            <KV label="Host">{a.entities.hostnames?.join(", ") || null}</KV>
            {a.entities.groups && <KV label="Group">{a.entities.groups.join(", ")}</KV>}
            <KV label="Events">{a.event_count}</KV>
            {rule && <KV label="MITRE">{rule.mitre}</KV>}
          </Card>
          <Card title="Investigation status">
            <select className="input w-full mb-3" value={status} onChange={(e) => setStatus(e.target.value as AlertStatus)}>
              {Object.entries(STATUS_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
            <div className="h-title mb-1">Analyst notes</div>
            <textarea className="input w-full h-36" maxLength={5000} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Record what you checked, who you contacted and your conclusion…" />
            <div className="flex items-center gap-3 mt-3">
              <button className="btn btn-primary" disabled={!dirty} onClick={() => void save()}>Save</button>
              {saved && !dirty && <span className="text-xs text-green-300">{saved}</span>}
              {saveErr && <span className="text-xs text-red-300">{saveErr}</span>}
            </div>
          </Card>
        </div>
      </div>

      <Card title={`Related event timeline (triggering events plus other activity by the same entities within ${data.context_minutes} min)`} className="mb-4">
        <ol className="relative border-l border-line ml-2">
          {timeline.map((t) => (
            <li key={t.id} className="ml-4 pb-3 cursor-pointer" onClick={() => setEv(t.id)}>
              <span className={`absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full ${t.is_trigger ? "bg-red-500" : "bg-slate-600"}`} />
              <div className="flex flex-wrap items-baseline gap-x-3 text-sm">
                <span className="font-mono text-xs text-slate-400">{t.ts.slice(11, 23)}</span>
                <span className={t.is_trigger ? "text-white" : "text-slate-400"}>{t.summary}</span>
                {t.is_trigger && <span className="text-[10px] uppercase tracking-wider text-red-300">trigger</span>}
              </div>
            </li>
          ))}
        </ol>
        <p className="text-xs text-slate-500">{timeline[0]?.ts.slice(0, 10)} · times in UTC · click an entry to see the raw event</p>
      </Card>

      <Card title="Triggering log events">
        <div className="overflow-x-auto"><table className="w-full min-w-[800px]">
          <thead><tr><th className="th">Time (UTC)</th><th className="th">ID</th><th className="th">User</th><th className="th">Source IP</th><th className="th">Host</th><th className="th">Detail</th></tr></thead>
          <tbody>{events.map((e) => (
            <tr key={e.id} className="row cursor-pointer" onClick={() => setEv(e.id)}>
              <td className="td font-mono text-xs whitespace-nowrap">{e.ts.replace("T", " ").replace("Z", "")}</td><td className="td">{e.event_id}</td>
              <td className="td">{e.username ?? "—"}</td><td className="td font-mono text-xs">{e.source_ip ?? "—"}</td><td className="td">{e.hostname ?? "—"}</td>
              <td className="td text-xs text-slate-400 break-all">{e.command_line ?? e.event_type}</td>
            </tr>))}</tbody>
        </table></div>
      </Card>
      {ev !== null && <EventDrawer id={ev} onClose={() => setEv(null)} />}
    </>
  );
}
