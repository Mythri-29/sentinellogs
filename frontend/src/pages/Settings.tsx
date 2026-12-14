import { useEffect, useState } from "react";
import { api, DetectionConfig } from "../api";
import { Card, ErrorBox, Field, Loading, PageHeader, useAsync } from "../ui";

const NUM: [keyof DetectionConfig, string, string][] = [
  ["failed_login_threshold", "Failed logons to alert (R001)", "Minimum failures inside the window"],
  ["failed_login_window_minutes", "Failed-logon window (minutes)", "Time window the threshold applies to"],
  ["failed_login_high_count", "High severity at (failures)", "Failures needed for HIGH"],
  ["spray_min_accounts", "Spraying: accounts per source", "Distinct accounts from one IP for HIGH"],
  ["success_after_failure_minutes", "Success follow-up window (minutes, R002)", "After the last failure"],
  ["process_group_minutes", "Group repeated process alerts (minutes, R003)", "Identical activity within this gap = one alert"],
  ["account_correlation_minutes", "Account → privilege window (minutes, R004)", "Creation then group add"],
];

export default function Settings() {
  const { data, error, loading, reload } = useAsync(() => api.settings(), []);
  const [cfg, setCfg] = useState<DetectionConfig | undefined>();
  const [groups, setGroups] = useState("");
  const [procs, setProcs] = useState("");
  const [pats, setPats] = useState("");
  const [msg, setMsg] = useState<string | undefined>();
  const [err, setErr] = useState<string | undefined>();

  function load(c: DetectionConfig) {
    setCfg(c); setGroups(c.privileged_groups.join("\n"));
    setProcs(JSON.stringify(c.suspicious_processes, null, 2)); setPats(JSON.stringify(c.command_patterns, null, 2));
  }
  useEffect(() => { if (data) load(data.detection); }, [data]);

  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (loading || !cfg || !data) return <Loading />;

  async function save() {
    setErr(undefined); setMsg(undefined);
    try {
      const body = {
        ...cfg!, privileged_groups: groups.split("\n").map((s) => s.trim()).filter(Boolean),
        suspicious_processes: JSON.parse(procs), command_patterns: JSON.parse(pats),
      };
      load(await api.saveDetection(body));
      setMsg("Saved. Re-run detection on the Threat Detection page to apply the new settings.");
    } catch (e) { setErr(e instanceof SyntaxError ? `Invalid JSON: ${e.message}` : (e as Error).message); }
  }
  async function reset() {
    setErr(undefined);
    try { load(await api.resetDetection()); setMsg("Defaults restored. Re-run detection to apply."); } catch (e) { setErr((e as Error).message); }
  }

  return (
    <>
      <PageHeader title="Settings" subtitle="Detection thresholds and watch-lists. Rules read these values on every run – nothing is hidden in code." />
      {msg && <div className="card card-pad border-green-900 text-green-300 text-sm mb-4">{msg}</div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <Card title="Thresholds and time windows" className="mb-4">
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {NUM.map(([k, label, hint]) => (
            <Field key={k} label={label}>
              <input type="number" min={1} className="input" value={cfg[k] as number} onChange={(e) => setCfg({ ...cfg, [k]: Number(e.target.value) })} />
              <span className="text-slate-500">{hint}</span>
            </Field>
          ))}
        </div>
      </Card>
      <Card title="Privileged groups (R004) – one per line" className="mb-4">
        <textarea className="input w-full h-32 font-mono" value={groups} onChange={(e) => setGroups(e.target.value)} />
      </Card>
      <Card title="Process watch-list (R003) – JSON" className="mb-4">
        <p className="text-xs text-slate-500 mb-2">Fields: name, severity (low/medium/high), description. A name match is only an indicator, never proof of malware.</p>
        <textarea className="input w-full h-48 font-mono text-xs" value={procs} onChange={(e) => setProcs(e.target.value)} spellCheck={false} />
      </Card>
      <Card title="Command-line patterns (R003) – JSON regular expressions" className="mb-4">
        <p className="text-xs text-slate-500 mb-2">Fields: id, name, severity, regex (case-insensitive, max 300 chars), description.</p>
        <textarea className="input w-full h-64 font-mono text-xs" value={pats} onChange={(e) => setPats(e.target.value)} spellCheck={false} />
      </Card>
      <div className="flex gap-2 mb-6">
        <button className="btn btn-primary" onClick={() => void save()}>Save detection settings</button>
        <button className="btn" onClick={() => void reset()}>Restore defaults</button>
      </div>
      <Card title="Environment">
        <dl className="grid grid-cols-[180px_1fr] gap-y-2 text-sm">
          <dt className="text-slate-400">Mode</dt><dd>Local only (backend bound to 127.0.0.1)</dd>
          <dt className="text-slate-400">Database file</dt><dd className="font-mono text-xs break-all">{data.database_path}</dd>
          <dt className="text-slate-400">Accepted files</dt><dd>{data.allowed_extensions.join(", ")} · max {data.max_upload_mb} MB · max {data.max_events.toLocaleString()} records</dd>
          <dt className="text-slate-400">External calls</dt><dd>None – uploaded logs are never sent anywhere</dd>
        </dl>
      </Card>
    </>
  );
}
