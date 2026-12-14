import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, NameCount } from "../api";
import { Card, chartTooltip, ErrorBox, Loading, NoDataset, PageHeader, Stat, useAsync, useDatasets } from "../ui";
import { timeLabel } from "./Overview";

function TopBar({ title, data, color }: { title: string; data: NameCount[]; color: string }) {
  return (
    <Card title={title}>
      {data.length === 0 ? <p className="text-sm text-slate-400">No data.</p> : (
        <div className="h-64"><ResponsiveContainer>
          <BarChart data={data} layout="vertical" margin={{ left: 20, right: 12 }}>
            <CartesianGrid stroke="#233253" strokeDasharray="3 3" />
            <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
            <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={120} />
            <Tooltip {...chartTooltip} />
            <Bar dataKey="count" name="Events" fill={color} />
          </BarChart>
        </ResponsiveContainer></div>
      )}
    </Card>
  );
}

export default function Analytics() {
  const { current } = useDatasets();
  const { data, error, loading, reload } = useAsync(() => (current ? api.patterns(current.id) : Promise.resolve(undefined)), [current?.id]);
  if (!current) return <><PageHeader title="Security Analytics" /><NoDataset /></>;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (loading || !data || data.empty) return <Loading />;
  const pts = data.logon_activity.points.map((p) => ({ ...p, label: timeLabel(p.t, data.logon_activity.bucket) }));
  const s = data.logon_summary;

  return (
    <>
      <PageHeader title="Security Analytics" subtitle="Patterns and trends in the selected dataset. Use these views to spot where to investigate; they are not detections by themselves." />
      <div className="grid grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
        <Stat label="Successful logons" value={s.success} tone="text-green-400" />
        <Stat label="Failed logons" value={s.failure} tone={s.failure ? "text-red-400" : "text-white"} />
        <Stat label="Failure rate" value={s.failure_rate === null ? "—" : `${s.failure_rate}%`} hint="failed ÷ (failed + successful)" />
      </div>
      <Card title={`Logon successes vs failures (per ${data.logon_activity.bucket})`} className="mb-4">
        <div className="h-64"><ResponsiveContainer>
          <AreaChart data={pts} margin={{ left: -10, right: 8, top: 5 }}>
            <CartesianGrid stroke="#233253" strokeDasharray="3 3" />
            <XAxis dataKey="label" stroke="#64748b" fontSize={11} minTickGap={24} />
            <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
            <Tooltip {...chartTooltip} labelFormatter={(_l, p) => (p?.[0]?.payload?.t as string | undefined)?.replace("T", " ").replace("Z", " UTC") ?? ""} />
            <Area type="monotone" dataKey="successes" name="Successful logons" stroke="#22c55e" fill="#22c55e" fillOpacity={0.25} />
            <Area type="monotone" dataKey="failures" name="Failed logons" stroke="#ef4444" fill="#ef4444" fillOpacity={0.35} />
          </AreaChart>
        </ResponsiveContainer></div>
      </Card>
      <div className="grid lg:grid-cols-2 gap-4 mb-4">
        <TopBar title="Top accounts by failed logons" data={data.top_failed_users} color="#ef4444" />
        <TopBar title="Top source IPs by failed logons" data={data.top_failed_sources} color="#f59e0b" />
      </div>
      <Card title="Events by hour of day (UTC)" className="mb-4">
        <div className="h-56"><ResponsiveContainer>
          <BarChart data={data.events_by_hour} margin={{ left: -10, right: 8 }}>
            <CartesianGrid stroke="#233253" strokeDasharray="3 3" />
            <XAxis dataKey="hour" stroke="#64748b" fontSize={11} />
            <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
            <Tooltip {...chartTooltip} labelFormatter={(h) => `${String(h).padStart(2, "0")}:00 – ${String(h).padStart(2, "0")}:59`} />
            <Bar dataKey="count" name="Events" fill="#3b82f6" />
          </BarChart>
        </ResponsiveContainer></div>
      </Card>
      <div className="grid lg:grid-cols-3 gap-4">
        <TopBar title="Busiest hosts" data={data.top_hosts} color="#3b82f6" />
        <TopBar title="Most started processes" data={data.top_processes} color="#8b5cf6" />
        <TopBar title="Event IDs" data={data.event_id_counts} color="#14b8a6" />
      </div>
    </>
  );
}
