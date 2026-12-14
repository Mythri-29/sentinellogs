import { useRef, useState } from "react";
import { api, Dataset } from "../api";
import { Card, ErrorBox, fmtNum, fmtTime, Icon, PageHeader, SourceBadge, useAsync, useDatasets } from "../ui";

const SCHEMA: [string, string, string][] = [
  ["Timestamp", "TimeCreated, UtcTime, Timestamp, time, @timestamp", "Required. Converted to UTC; naive times are assumed UTC."],
  ["Event ID", "EventID, EventCode", "Required. Number such as 4624, 4625, 4688, 1."],
  ["Username", "TargetUserName / SubjectUserName / User / Username", "Which one is used depends on the event ID."],
  ["Source IP", "IpAddress, SourceIp, src_ip, ClientIp", "Validated; invalid values are dropped with a warning."],
  ["Hostname", "Computer, ComputerName, Hostname", "Machine that recorded the event."],
  ["Event type", "derived from event ID (or EventType / Category)", "e.g. Logon Failure, Process Creation."],
  ["Process name", "Image, NewProcessName, ProcessName", "File name only; full path is kept in the raw event."],
  ["Command line", "CommandLine", "Optional but important for process rules."],
  ["Status", "Status, Outcome, Keywords", "Failure / Success where it can be determined."],
  ["Raw event", "the whole original record", "Always preserved unchanged."],
];

export default function LogUpload() {
  const { datasets, refresh, setCurrentId } = useDatasets();
  const samples = useAsync(() => api.samples(), [datasets.length]);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | undefined>();
  const [last, setLast] = useState<{ ds: Dataset; alerts?: number } | undefined>();
  const [drag, setDrag] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  async function doUpload(file?: File) {
    if (!file) return;
    setBusy("upload"); setErr(undefined);
    try {
      const res = await api.upload(file);
      setLast({ ds: res.dataset, alerts: res.detection?.alerts });
      await refresh(); setCurrentId(res.dataset.id);
    } catch (e) { setErr((e as Error).message); } finally { setBusy(null); if (input.current) input.current.value = ""; }
  }
  async function loadSample(key: string) {
    setBusy(key); setErr(undefined);
    try {
      const res = await api.loadSample(key);
      setLast({ ds: res.dataset });
      await refresh(); setCurrentId(res.dataset.id);
    } catch (e) { setErr((e as Error).message); } finally { setBusy(null); }
  }
  async function remove(d: Dataset) {
    if (!window.confirm(`Delete "${d.name}" and its alerts? This cannot be undone.`)) return;
    try { await api.deleteDataset(d.id); setLast(undefined); await refresh(); } catch (e) { setErr((e as Error).message); }
  }

  const rep = last?.ds.report;
  return (
    <>
      <PageHeader title="Log Upload & Parsing" subtitle="Upload CSV, JSON or JSON Lines exports of Windows Security / Sysmon events, or load a synthetic sample. Files are parsed locally in memory and never executed or sent anywhere. Native .evtx is not supported – export it first (Get-WinEvent | Export-Csv)." />
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}

      <div className="grid lg:grid-cols-2 gap-4 mb-4">
        <Card title="Upload a log file">
          <div onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
            onDrop={(e) => { e.preventDefault(); setDrag(false); void doUpload(e.dataTransfer.files[0]); }}
            className={`border-2 border-dashed rounded-lg p-8 text-center ${drag ? "border-accent bg-accent-soft/30" : "border-line"}`}>
            <div className="flex justify-center text-slate-400 mb-2"><Icon name="upload" size={28} /></div>
            <p className="text-sm text-slate-300">Drag a file here, or</p>
            <button className="btn btn-primary mt-3" disabled={busy !== null} onClick={() => input.current?.click()}>{busy === "upload" ? "Parsing…" : "Choose file"}</button>
            <input ref={input} type="file" className="hidden" accept=".csv,.json,.jsonl,.ndjson" onChange={(e) => void doUpload(e.target.files?.[0])} />
            <p className="text-xs text-slate-500 mt-3">.csv · .json · .jsonl · .ndjson · max 25 MB</p>
          </div>
        </Card>
        <Card title="Sample datasets (synthetic)">
          {samples.error && <ErrorBox message={samples.error} />}
          <div className="space-y-3">
            {samples.data?.map((s) => (
              <div key={s.key} className="flex items-start justify-between gap-3 border border-line rounded-md p-3">
                <div className="min-w-0"><div className="text-sm font-medium text-white">{s.title}</div><div className="text-xs text-slate-400 mt-1">{s.description}</div></div>
                <button className="btn shrink-0" disabled={!s.available || busy !== null} onClick={() => void loadSample(s.key)}>
                  {busy === s.key ? "Loading…" : s.loaded_dataset_id ? "Open" : "Load"}
                </button>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {last && rep && (
        <Card title={`Parsing report – ${last.ds.name}`} className="mb-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3 text-sm">
            <div><div className="text-slate-400 text-xs">Records read</div><div className="text-lg">{fmtNum(rep.total_records)}</div></div>
            <div><div className="text-slate-400 text-xs">Valid events</div><div className="text-lg text-green-300">{fmtNum(rep.valid_records)}</div></div>
            <div><div className="text-slate-400 text-xs">Rejected</div><div className={`text-lg ${rep.rejected_records ? "text-red-300" : ""}`}>{fmtNum(rep.rejected_records)}</div></div>
            <div><div className="text-slate-400 text-xs">Alerts generated</div><div className="text-lg">{last.alerts ?? last.ds.alert_count ?? "—"}</div></div>
          </div>
          <div className="text-sm space-y-1 text-slate-300">
            <div>Time range: {fmtTime(rep.time_range?.first)} → {fmtTime(rep.time_range?.last)}</div>
            {Object.entries(rep.rejection_reasons).map(([k, v]) => <div key={k} className="text-red-300">Rejected – {k.replace(/_/g, " ")}: {v}</div>)}
            {Object.entries(rep.warnings).map(([k, v]) => <div key={k} className="text-amber-300">Warning – {k.replace(/_/g, " ")}: {v}</div>)}
            {Object.entries(rep.missing_fields).map(([k, v]) => <div key={k} className="text-slate-400">Missing {k.replace(/_/g, " ")}: {v} events</div>)}
            {rep.duplicate_records > 0 && <div className="text-slate-400">Exact duplicate records (kept): {rep.duplicate_records}</div>}
            {rep.notes.map((n) => <div key={n} className="text-slate-400">{n}</div>)}
          </div>
          <div className="mt-3">
            <div className="h-title mb-1">Column mapping detected</div>
            <div className="flex flex-wrap gap-2">
              {Object.entries(rep.field_mapping).map(([k, v]) => <span key={k} className="text-xs px-2 py-1 rounded bg-ink-900 border border-line"><span className="text-slate-400">{k}</span> ← <span className="font-mono">{v}</span></span>)}
            </div>
          </div>
          <a className="btn btn-primary mt-4" href="#/events">Explore events</a> <a className="btn mt-4" href="#/alerts">View alerts</a>
        </Card>
      )}

      <Card title="Loaded datasets" className="mb-4">
        {datasets.length === 0 ? <p className="text-sm text-slate-400">Nothing loaded yet.</p> : (
          <div className="overflow-x-auto"><table className="w-full">
            <thead><tr><th className="th">Name</th><th className="th">Origin</th><th className="th">Events</th><th className="th">Rejected</th><th className="th">Alerts</th><th className="th">Loaded</th><th className="th" /></tr></thead>
            <tbody>{datasets.map((d) => (
              <tr key={d.id} className="row">
                <td className="td">{d.name}</td><td className="td"><SourceBadge source={d.source} /></td>
                <td className="td">{fmtNum(d.event_count)}</td><td className="td">{d.rejected_records}</td><td className="td">{d.alert_count}</td>
                <td className="td text-slate-400 whitespace-nowrap">{d.created_at.replace("T", " ").replace("Z", "")}</td>
                <td className="td text-right"><button className="btn btn-danger" onClick={() => void remove(d)}>Delete</button></td>
              </tr>))}</tbody>
          </table></div>
        )}
      </Card>

      <Card title="Common event schema">
        <p className="text-sm text-slate-400 mb-3">Column names are matched case-insensitively and ignoring punctuation. A record needs a valid timestamp and event ID; everything else is optional.</p>
        <div className="overflow-x-auto"><table className="w-full">
          <thead><tr><th className="th">Field</th><th className="th">Accepted source columns</th><th className="th">Notes</th></tr></thead>
          <tbody>{SCHEMA.map(([a, b, c]) => <tr key={a} className="row"><td className="td font-medium">{a}</td><td className="td font-mono text-xs">{b}</td><td className="td text-slate-400">{c}</td></tr>)}</tbody>
        </table></div>
      </Card>
    </>
  );
}
