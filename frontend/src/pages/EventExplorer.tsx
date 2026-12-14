import { useEffect, useState } from "react";
import { api, EventDetail } from "../api";
import { Card, ErrorBox, Field, fmtTime, Icon, KV, Loading, NoDataset, PageHeader, Pagination, SeverityBadge, useAsync, useDatasets } from "../ui";

interface Filters { q: string; event_id: string; username: string; source_ip: string; event_type: string; severity: string; date_from: string; date_to: string }
const EMPTY: Filters = { q: "", event_id: "", username: "", source_ip: "", event_type: "", severity: "", date_from: "", date_to: "" };

export default function EventExplorer() {
  const { current } = useDatasets();
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState({ col: "ts", order: "desc" });
  const [selected, setSelected] = useState<number | null>(null);

  const facets = useAsync(() => (current ? api.facets(current.id) : Promise.resolve(undefined)), [current?.id]);
  const events = useAsync(
    () => (current ? api.events({ dataset_id: current.id, ...filters, page, page_size: 50, sort: sort.col, order: sort.order }) : Promise.resolve(undefined)),
    [current?.id, filters, page, sort.col, sort.order]);

  useEffect(() => { setPage(1); }, [filters, current?.id]);
  if (!current) return <><PageHeader title="Event Explorer" /><NoDataset /></>;

  const set = (k: keyof Filters) => (e: { target: { value: string } }) => setDraft({ ...draft, [k]: e.target.value });
  const apply = () => setFilters(draft);
  const reset = () => { setDraft(EMPTY); setFilters(EMPTY); };
  const toggleSort = (col: string) => setSort((s) => (s.col === col ? { col, order: s.order === "asc" ? "desc" : "asc" } : { col, order: "asc" }));
  const arrow = (col: string) => (sort.col === col ? (sort.order === "asc" ? " ▲" : " ▼") : "");
  const th = (col: string, label: string) => <th className="th cursor-pointer select-none" onClick={() => toggleSort(col)}>{label}{arrow(col)}</th>;

  return (
    <>
      <PageHeader title="Event Explorer" subtitle="Search and filter normalised events. Click a row to inspect the event and its original raw record." />
      <Card className="mb-4">
        <form className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3" onSubmit={(e) => { e.preventDefault(); apply(); }}>
          <Field label="Search (any field, command line, raw)"><input className="input" value={draft.q} onChange={set("q")} placeholder="e.g. powershell, 203.0.113.45" /></Field>
          <Field label="Event ID">
            <select className="input" value={draft.event_id} onChange={set("event_id")}>
              <option value="">All</option>
              {facets.data?.event_ids.map((e) => <option key={e.event_id} value={e.event_id}>{e.event_id} – {e.event_type} ({e.count})</option>)}
            </select>
          </Field>
          <Field label="Event type">
            <select className="input" value={draft.event_type} onChange={set("event_type")}>
              <option value="">All</option>
              {facets.data?.event_types.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </Field>
          <Field label="Severity">
            <select className="input" value={draft.severity} onChange={set("severity")}>
              <option value="">All</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option>
            </select>
          </Field>
          <Field label="Username contains"><input className="input" value={draft.username} onChange={set("username")} /></Field>
          <Field label="Source IP contains"><input className="input" value={draft.source_ip} onChange={set("source_ip")} /></Field>
          <Field label="From (UTC date)"><input type="date" className="input" value={draft.date_from} onChange={set("date_from")} /></Field>
          <Field label="To (UTC date)"><input type="date" className="input" value={draft.date_to} onChange={set("date_to")} /></Field>
          <div className="flex gap-2 sm:col-span-2 lg:col-span-4">
            <button className="btn btn-primary" type="submit">Apply filters</button>
            <button className="btn" type="button" onClick={reset}>Reset</button>
          </div>
        </form>
      </Card>

      {events.error && <ErrorBox message={events.error} onRetry={events.reload} />}
      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px]">
            <thead><tr>{th("ts", "Time (UTC)")}{th("event_id", "ID")}{th("event_type", "Event type")}{th("username", "User")}{th("source_ip", "Source IP")}{th("hostname", "Host")}<th className="th">Process</th>{th("severity", "Severity")}</tr></thead>
            <tbody>
              {events.data?.items.map((e) => (
                <tr key={e.id} className="row cursor-pointer" onClick={() => setSelected(e.id)}>
                  <td className="td whitespace-nowrap font-mono text-xs">{e.ts.replace("T", " ").replace("Z", "")}</td>
                  <td className="td">{e.event_id}</td><td className="td">{e.event_type}</td>
                  <td className="td">{e.username ?? "—"}{e.target_user ? <span className="text-slate-500"> → {e.target_user}</span> : null}</td>
                  <td className="td font-mono text-xs">{e.source_ip ?? "—"}</td><td className="td">{e.hostname ?? "—"}</td>
                  <td className="td font-mono text-xs">{e.process_name ?? "—"}</td>
                  <td className="td"><SeverityBadge severity={e.severity} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {events.loading && !events.data && <Loading />}
        {events.data && events.data.items.length === 0 && <div className="p-6 text-center text-sm text-slate-400">No events match these filters.</div>}
        {events.data && <Pagination page={events.data.page} pages={events.data.pages} total={events.data.total} onPage={setPage} />}
      </div>
      {selected !== null && <EventDrawer id={selected} onClose={() => setSelected(null)} />}
    </>
  );
}

export function EventDrawer({ id, onClose }: { id: number; onClose: () => void }) {
  const { data, error } = useAsync<EventDetail>(() => api.event(id), [id]);
  let raw = data?.raw ?? "";
  try { raw = JSON.stringify(JSON.parse(raw), null, 2); } catch { /* show as stored */ }
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={onClose}>
      <aside className="w-full max-w-xl h-full bg-ink-900 border-l border-line overflow-y-auto p-5" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">Event #{id}</h2>
          <button className="text-slate-400 hover:text-white" onClick={onClose} aria-label="Close"><Icon name="close" /></button>
        </div>
        {error && <ErrorBox message={error} />}
        {!data && !error && <Loading />}
        {data && (
          <>
            <div className="card card-pad mb-4">
              <KV label="Time">{fmtTime(data.ts)}</KV><KV label="Event ID">{data.event_id} – {data.event_type}</KV>
              <KV label="Severity"><SeverityBadge severity={data.severity} /></KV><KV label="Status">{data.status}</KV>
              <KV label="Username">{data.username}</KV>{data.target_user && <KV label="Target account">{data.target_user}</KV>}
              {data.group_name && <KV label="Group">{data.group_name}</KV>}
              <KV label="Source IP">{data.source_ip}</KV><KV label="Host">{data.hostname}</KV>
              {data.process_name && <KV label="Process">{data.process_name}</KV>}
              {data.parent_process && <KV label="Parent process">{data.parent_process}</KV>}
              {data.command_line && <KV label="Command line"><code className="text-xs break-all">{data.command_line}</code></KV>}
              <KV label="Source row">{data.source_row}</KV>
            </div>
            <div className="h-title mb-2">Original raw event</div>
            <pre className="bg-ink-950 border border-line rounded-md p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all">{raw}</pre>
          </>
        )}
      </aside>
    </div>
  );
}
