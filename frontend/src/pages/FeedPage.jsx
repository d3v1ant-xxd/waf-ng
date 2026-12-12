import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Pause, Play, Search, Trash2, Terminal } from "lucide-react";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useApi, useLoad, fmtTime, errMsg } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { VerdictBadge, ModuleTags, ScoreBar, Panel, Metric, PageTitle, Empty, Tag, ActionBadge } from "@/components/soc";
import EventInspector from "@/components/EventInspector";
import { cn } from "@/lib/utils";

function FeedRow({ e, selected, isNew, onClick }) {
  return (
    <tr data-testid="live-feed-row" onClick={onClick}
      className={cn("h-10 text-xs border-b border-white/[0.05] cursor-pointer transition-colors", isNew && "row-in",
        selected ? "bg-emerald-500/[0.08]" : "hover:bg-white/[0.03]")}>
      <td className="pl-4 pr-2 font-mono text-zinc-500 whitespace-nowrap">{fmtTime(e.ts)}</td>
      <td className="px-2 font-mono text-zinc-200 whitespace-nowrap">{e.client_ip}<span className="ml-1.5 text-zinc-500">{e.country}</span></td>
      <td className="px-2 font-mono text-zinc-300 max-w-[220px] truncate" title={e.path + (e.query ? "?" + e.query : "")}>
        <span className="text-cyan-300 mr-1.5">{e.method}</span><span className="text-zinc-500">/{e.site}</span>{e.path}{e.query && <span className="text-zinc-500">?{e.query}</span>}
      </td>
      <td className="px-2"><ModuleTags modules={e.modules} /></td>
      <td className="px-2"><ScoreBar score={e.score} threshold={e.threshold} /></td>
      <td className="px-2 pr-4"><div className="flex items-center gap-1">{e.honeypot ? <Tag honey>honeypot</Tag> : <VerdictBadge verdict={e.verdict} />}<ActionBadge action={e.action} /></div></td>
    </tr>
  );
}

export default function FeedPage() {
  const api = useApi();
  const { site } = useSites();
  const [paused, setPaused] = useState(false);
  const [verdict, setVerdict] = useState("all");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState(null);
  const seen = useRef(new Set());
  const first = useRef(true);

  const params = { site: site || undefined, verdict: verdict === "all" || verdict === "honeypot" ? undefined : verdict, honeypot: verdict === "honeypot" ? true : undefined, q: q || undefined, limit: 150 };
  const { data: events, reload } = useLoad(() => api.get("/events", { params }).then((r) => r.data), [site, verdict, q], paused ? 0 : 2500);
  const { data: stats } = useLoad(() => api.get("/stats", { params: { site: site || undefined, hours: 24 } }).then((r) => r.data), [site], paused ? 0 : 6000);

  const newIds = new Set();
  (events || []).forEach((e) => { if (!seen.current.has(e.id)) { if (!first.current) newIds.add(e.id); seen.current.add(e.id); } });
  if (events) first.current = false;

  const clear = async () => {
    if (!window.confirm(`Delete all logged events${site ? ` for ${site}` : ""}? This cannot be undone.`)) return;
    try { const r = await api.delete("/events", { params: { site: site || undefined } }); toast.success(`${r.data.deleted} events cleared`); setSelected(null); reload(); }
    catch (e) { toast.error(errMsg(e)); }
  };
  const v = stats?.verdicts || {};

  return (
    <>
      <PageTitle title="Live feed" sub="Every request that passes through the WAF, scored by each detection module. In Detect mode attacks still land so you can see their effect; in Enforce mode red BLOCKED / JAILED tags show what was stopped."
        right={<Link to="/playground" data-testid="feed-goto-playground" className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 transition-colors"><Terminal className="w-4 h-4" />Launch attacks</Link>} />

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <Metric testId="metric-total" label="requests · 24h" value={stats?.total ?? "—"} />
        <Metric testId="metric-would-block" label="would block" value={v.would_block ?? 0} tone="red" />
        <Metric testId="metric-suspicious" label="suspicious" value={v.suspicious ?? 0} tone="amber" />
        <Metric testId="metric-clean" label="clean" value={v.clean ?? 0} tone="green" />
        <Metric testId="metric-honeypot" label="honeypot hits" value={stats?.honeypot_hits ?? 0} tone="pink" />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <Panel className="xl:col-span-7 min-w-0" bodyClass="p-0" testId="live-feed-panel"
          title={<span className="flex items-center gap-2">{!paused && <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />}request stream · {events?.length ?? 0}</span>}
          right={
            <div className="flex items-center gap-2">
              <div className="relative hidden sm:block">
                <Search className="w-3.5 h-3.5 absolute left-2 top-1/2 -translate-y-1/2 text-zinc-500" />
                <Input data-testid="live-feed-search-input" value={q} onChange={(e) => setQ(e.target.value)} placeholder="path, ip, ua…" className="h-8 w-40 pl-7 text-xs font-mono bg-[#080c10] border-white/10 rounded-sm" />
              </div>
              <Select value={verdict} onValueChange={setVerdict}>
                <SelectTrigger data-testid="live-feed-verdict-filter" className="h-8 w-[130px] text-xs font-mono bg-[#080c10] border-white/10 rounded-sm"><SelectValue /></SelectTrigger>
                <SelectContent className="bg-[#0d131a] border-white/10">
                  <SelectItem value="all">All verdicts</SelectItem>
                  <SelectItem value="would_block">Would block</SelectItem>
                  <SelectItem value="suspicious">Suspicious</SelectItem>
                  <SelectItem value="clean">Clean</SelectItem>
                  <SelectItem value="honeypot">Honeypot</SelectItem>
                </SelectContent>
              </Select>
              <button data-testid="live-feed-pause-toggle" onClick={() => setPaused(!paused)} title={paused ? "Resume" : "Pause"} className="h-8 w-8 grid place-items-center border border-white/10 rounded-sm text-zinc-300 hover:text-emerald-300 hover:border-emerald-500/40 transition-colors">
                {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              </button>
              <button data-testid="live-feed-clear-button" onClick={clear} title="Clear events" className="h-8 w-8 grid place-items-center border border-white/10 rounded-sm text-zinc-400 hover:text-red-300 hover:border-red-500/40 transition-colors"><Trash2 className="w-3.5 h-3.5" /></button>
            </div>
          }>
          <div className="overflow-auto soc-scroll max-h-[65vh]">
            {events && events.length === 0 ? (
              <Empty>No traffic yet. Open the demo shop through the WAF or fire a payload from the playground.</Empty>
            ) : (
              <table data-testid="live-feed-table" className="w-full text-left">
                <thead className="sticky top-0 bg-[#0d131a] z-10">
                  <tr className="text-[10px] font-mono uppercase tracking-[0.14em] text-zinc-500 border-b border-white/[0.08]">
                    <th className="pl-4 pr-2 py-2 font-normal">time</th><th className="px-2 font-normal">source</th>                    <th className="px-2 font-normal">request</th><th className="px-2 font-normal">modules</th><th className="px-2 font-normal">score</th><th className="px-2 pr-4 font-normal">verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {(events || []).map((e) => <FeedRow key={e.id} e={e} isNew={newIds.has(e.id)} selected={selected === e.id} onClick={() => setSelected(e.id)} />)}
                </tbody>
              </table>
            )}
          </div>
        </Panel>
        <Panel className="xl:col-span-5 xl:sticky xl:top-20" title="request inspector" testId="inspector-panel">
          {selected ? <EventInspector id={selected} showOpen /> : <Empty>Select a request to inspect its payload, matched rules and score.</Empty>}
        </Panel>
      </div>
    </>
  );
}
