import { useState } from "react";
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, BarChart, Bar, CartesianGrid } from "recharts";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useApi, useLoad } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Metric, Empty, MODULE_LABEL } from "@/components/soc";

const tip = { contentStyle: { background: "#0d131a", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 4, fontSize: 12, fontFamily: "JetBrains Mono" }, labelStyle: { color: "#a1a1aa" } };

function TopList({ items, testId, mono = true }) {
  if (!items?.length) return <Empty>No data</Empty>;
  const max = items[0].count;
  return (
    <div data-testid={testId} className="flex flex-col gap-2">
      {items.map((i) => (
        <div key={i.name} className="relative">
          <div className="absolute inset-y-0 left-0 bg-red-500/10 rounded-sm" style={{ width: `${(i.count / max) * 100}%` }} />
          <div className="relative flex justify-between gap-3 px-2 py-1 text-xs">
            <span className={`${mono ? "font-mono" : ""} text-zinc-300 truncate`} title={i.name}>{i.name}</span>
            <span className="font-mono text-zinc-100 tabular-nums">{i.count}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

export default function StatsPage() {
  const api = useApi();
  const { site } = useSites();
  const [hours, setHours] = useState("24");
  const { data: s } = useLoad(() => api.get("/stats", { params: { site: site || undefined, hours } }).then((r) => r.data), [site, hours], 10000);
  const v = s?.verdicts || {};
  const tl = (s?.timeline || []).map((b) => ({ ...b, label: new Date(b.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }) }));
  const mods = (s?.modules || []).map((m) => ({ ...m, label: MODULE_LABEL[m.name] || m.name }));

  return (
    <>
      <PageTitle title="Threat stats" sub="Attack mix, targets and payloads across attached sites."
        right={
          <Select value={hours} onValueChange={setHours}>
            <SelectTrigger data-testid="stats-range-select" className="h-8 w-[140px] text-xs font-mono bg-[#0d131a] border-white/10 rounded-sm"><SelectValue /></SelectTrigger>
            <SelectContent className="bg-[#0d131a] border-white/10">
              <SelectItem value="1">Last hour</SelectItem><SelectItem value="24">Last 24 hours</SelectItem><SelectItem value="168">Last 7 days</SelectItem><SelectItem value="720">Last 30 days</SelectItem>
            </SelectContent>
          </Select>
        } />
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Metric testId="stats-total" label="requests" value={s?.total ?? "—"} />
        <Metric testId="stats-would-block" label="would block" value={v.would_block ?? 0} tone="red" />
        <Metric testId="stats-suspicious" label="suspicious" value={v.suspicious ?? 0} tone="amber" />
        <Metric testId="stats-honeypot" label="honeypot hits" value={s?.honeypot_hits ?? 0} tone="pink" />
      </div>
      <Panel title="traffic over time" testId="stats-timeline">
        {tl.length ? (
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={tl}>
                <CartesianGrid stroke="rgba(255,255,255,0.05)" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: "#71717a", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "#71717a", fontSize: 11 }} axisLine={false} tickLine={false} width={32} allowDecimals={false} />
                <Tooltip {...tip} />
                <Area type="monotone" dataKey="clean" stackId="1" stroke="#10b981" fill="#10b981" fillOpacity={0.15} />
                <Area type="monotone" dataKey="suspicious" stackId="1" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.2} />
                <Area type="monotone" dataKey="would_block" stackId="1" stroke="#ef4444" fill="#ef4444" fillOpacity={0.25} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : <Empty>No traffic in this range</Empty>}
      </Panel>
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel className="lg:col-span-5" title="attacks by module" testId="stats-modules">
          {mods.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={mods} layout="vertical" margin={{ left: 10 }}>
                  <XAxis type="number" hide allowDecimals={false} />
                  <YAxis type="category" dataKey="label" tick={{ fill: "#a1a1aa", fontSize: 11, fontFamily: "JetBrains Mono" }} axisLine={false} tickLine={false} width={80} />
                  <Tooltip {...tip} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
                  <Bar dataKey="count" fill="#06b6d4" radius={[0, 2, 2, 0]} barSize={14} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : <Empty>No detections</Empty>}
        </Panel>
        <Panel className="lg:col-span-7" title="top payload fragments"><TopList items={s?.payloads} testId="stats-payloads" /></Panel>
        <Panel className="lg:col-span-4" title="top targeted paths"><TopList items={s?.paths} testId="stats-paths" /></Panel>
        <Panel className="lg:col-span-4" title="attacks by site"><TopList items={s?.sites} testId="stats-sites" /></Panel>
        <Panel className="lg:col-span-4" title="attacker countries"><TopList items={s?.countries} testId="stats-countries" /></Panel>
      </div>
    </>
  );
}
