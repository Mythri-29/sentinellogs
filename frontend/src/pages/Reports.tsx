import { api } from "../api";
import { Card, ErrorBox, Icon, Loading, NoDataset, PageHeader, SeverityBadge, StatusBadge, useAsync, useDatasets } from "../ui";

export default function Reports() {
  const { current } = useDatasets();
  const alerts = useAsync(() => (current ? api.alerts({ dataset_id: current.id, page_size: 200 }) : Promise.resolve(undefined)), [current?.id]);
  if (!current) return <><PageHeader title="Incident Reports" /><NoDataset /></>;
  return (
    <>
      <PageHeader title="Incident Reports" subtitle="Generate PDF reports locally. Alert reports include the summary, rule logic, severity justification, evidence, timeline, your analyst notes, remediation and the limitations of the analysis." />
      <Card title="Overall analysis summary" className="mb-4">
        <p className="text-sm text-slate-400 mb-3">Dataset overview, key figures, severity distribution, rule statistics, all alerts and limitations for <span className="text-slate-200">{current.name}</span>.</p>
        <a className="btn btn-primary" href={api.summaryReportUrl(current.id)}><Icon name="download" size={16} />Download summary PDF</a>
      </Card>
      <Card title="Individual alert reports">
        {alerts.loading && <Loading />}
        {alerts.error && <ErrorBox message={alerts.error} onRetry={alerts.reload} />}
        {alerts.data && alerts.data.items.length === 0 && <p className="text-sm text-slate-400">No alerts to report on.</p>}
        {alerts.data && alerts.data.items.length > 0 && (
          <div className="overflow-x-auto"><table className="w-full">
            <thead><tr><th className="th">Severity</th><th className="th">Alert</th><th className="th">Status</th><th className="th">Notes</th><th className="th" /></tr></thead>
            <tbody>{alerts.data.items.map((a) => (
              <tr key={a.id} className="row">
                <td className="td"><SeverityBadge severity={a.severity} /></td>
                <td className="td"><a className="text-accent hover:underline" href={`#/alerts/${a.id}`}>{a.title}</a><div className="text-xs text-slate-500">{a.username ?? ""} {a.source_ip ?? ""}</div></td>
                <td className="td"><StatusBadge status={a.status} /></td>
                <td className="td text-xs text-slate-400">{a.notes ? "Included" : "None yet"}</td>
                <td className="td text-right"><a className="btn" href={api.alertReportUrl(a.id)}><Icon name="download" size={16} />PDF</a></td>
              </tr>))}</tbody>
          </table></div>
        )}
      </Card>
    </>
  );
}
