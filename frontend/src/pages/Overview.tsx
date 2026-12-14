import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api";
import { Card, chartTooltip, ErrorBox, fmtNum, Loading, NoDataset, PageHeader, SEV_COLOR, SeverityBadge, SourceBadge, Stat, StatusBadge, useAsync, useDatasets } from "../ui";

export const timeLabel = (t: string, bucket: string) => (bucket === "day" ? t.slice(5, 10) : t.slice(11, 16));

export default function Overview() {
  const { current, loading: dsLoading } = useDatasets();
  const { data, error, loading, reload } = useAsync(() => (current ? api.overview(current.id) : Promise.resolve(undefined)), [current?.id]);
  if (dsLoading) return <Loading />;
  if (!current) return <><PageHeader title="Overview" /><NoDataset /></>;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (loading || !data || data.empty) return <Loading />;
  const t = data.totals;
  const pts = data.activity.points.map((p) => ({ ...p, label: timeLabel(p.t, data.activity.bucket) }));

  return (
    <>
      <PageHeader title="Overview" subtitle={`All figures are calculated from the selected dataset: ${data.dataset.name}`}
        actions={<SourceBadge source={data.dataset.source} />} />
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <Stat label="Events analysed" value={fmtNum(t.events)} hint={`${t.hosts} hosts · ${t.users} users`} />
        <Stat label="Alerts generated" value={t.alerts} />
        <Stat label="High severity" value={t.high_alerts} tone={t.high_alerts ? "text-red-400" : "text-white"} />
        <Stat label="Alerts triaged" value={t.alerts_triaged} hint="status other than New" />
      </div>

      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title={`Event activity over time (per ${data.activity.bucket})`} className="lg:col-span-2">
          <div className="h-64">
            <ResponsiveContainer>
              <AreaChart data={pts} margin={{ left: -10, right: 8, top: 5 }}>
                <CartesianGrid stroke="#233253" strokeDasharray="3 3" />
                <XAxis dataKey="label" stroke="#64748b" fontSize={11} minTickGap={24} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip {...chartTooltip} labelFormatter={(_l, p) => (p?.[0]?.payload?.t as string | undefined)?.replace("T", " ").replace("Z", " UTC") ?? ""} />
                <Area type="monotone" dataKey="total" name="All events" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.25} />
                <Area type="monotone" dataKey="failures" name="Failed logons" stroke="#ef4444" fill="#ef4444" fillOpacity={0.35} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Events by severity">
          <div className="h-64">
            <ResponsiveContainer>
              <BarChart data={data.severity_distribution} margin={{ left: -10, right: 8, top: 5 }}>
                <CartesianGrid stroke="#233253" strokeDasharray="3 3" />
                <XAxis dataKey="severity" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip {...chartTooltip} />
                <Bar dataKey="count" name="Events">
                  {data.severity_distribution.map((d) => <Cell key={d.severity} fill={SEV_COLOR[d.severity]} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="text-xs text-slate-500 mt-2">Severity comes from the event type, raised to the severity of any alert the event triggered.</p>
        </Card>
      </div>

      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="Most frequent event types">
          <div className="h-64">
            <ResponsiveContainer>
              <BarChart data={data.top_event_types} layout="vertical" margin={{ left: 20, right: 12 }}>
                <CartesianGrid stroke="#233253" strokeDasharray="3 3" />
                <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={140} />
                <Tooltip {...chartTooltip} />
                <Bar dataKey="count" name="Events" fill="#3b82f6" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Detection rule statistics" className="lg:col-span-2">
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr><th className="th">Rule</th><th className="th">Alerts</th><th className="th">High</th><th className="th">Medium</th><th className="th">Low</th><th className="th">Open</th></tr></thead>
              <tbody>
                {data.rule_stats.map((r) => (
                  <tr key={r.rule_id} className="row">
                    <td className="td"><span className="text-slate-500 mr-2">{r.rule_id}</span>{r.name}</td>
                    <td className="td font-semibold">{r.alerts}</td>
                    <td className="td text-red-300">{r.high}</td><td className="td text-amber-300">{r.medium}</td>
                    <td className="td text-green-300">{r.low}</td><td className="td">{r.open}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <Card title="Recent alerts" right={<a className="text-xs text-accent" href="#/alerts">View all</a>}>
        {data.recent_alerts.length === 0 ? <p className="text-sm text-slate-400">No alerts for this dataset.</p> : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr><th className="th">Severity</th><th className="th">Alert</th><th className="th">First seen</th><th className="th">User</th><th className="th">Source IP</th><th className="th">Status</th></tr></thead>
              <tbody>
                {data.recent_alerts.map((a) => (
                  <tr key={a.id} className="row cursor-pointer" onClick={() => { window.location.hash = `/alerts/${a.id}`; }}>
                    <td className="td"><SeverityBadge severity={a.severity} /></td>
                    <td className="td"><a className="text-accent hover:underline" href={`#/alerts/${a.id}`}>{a.title}</a></td>
                    <td className="td whitespace-nowrap text-slate-400">{a.first_ts.replace("T", " ").slice(0, 19)}</td>
                    <td className="td">{a.username ?? "—"}</td><td className="td font-mono text-xs">{a.source_ip ?? "—"}</td>
                    <td className="td"><StatusBadge status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
