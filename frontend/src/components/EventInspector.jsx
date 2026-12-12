import { Link } from "react-router-dom";
import { Copy, ExternalLink, Download } from "lucide-react";
import { toast } from "sonner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useApi, useLoad, wafUrl, fmtDate } from "@/lib/api";
import { VerdictBadge, Code, Micro, Tag, Empty, MODULE_LABEL, ActionBadge } from "@/components/soc";
import { cn } from "@/lib/utils";

const SEV_CLS = { critical: "text-red-400", error: "text-orange-400", warning: "text-amber-400", notice: "text-zinc-400" };

function rawRequest(e) {
  const lines = [`${e.method} ${e.path}${e.query ? "?" + e.query : ""} HTTP/1.1`];
  Object.entries(e.headers || {}).forEach(([k, v]) => {
    if (!["authorization", "cookie"].includes(k)) lines.push(`${k}: ${v}`);
  });
  return lines.join("\n") + (e.body ? `\n\n${e.body}` : "");
}

const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

function curlOf(e) {
  const url = wafUrl(e.site, e.path) + (e.query ? `?${e.query}` : "");
  let c = `curl -i --path-as-is -X ${e.method} ${shq(url)}`;
  if (e.user_agent) c += ` -A ${shq(e.user_agent)}`;
  if (e.body) c += ` --data ${shq(e.body)}`;
  return c;
}

function RulesTable({ rules }) {
  if (!rules.length) return <Empty>No rule matched. This request is clean.</Empty>;
  return (
    <div data-testid="inspector-matched-rules-list" className="divide-y divide-white/[0.06] border border-white/[0.08] rounded-sm">
      {rules.map((r) => (
        <div key={r.id} className="p-3 grid grid-cols-[auto_1fr_auto] gap-x-3 gap-y-1 items-start">
          <span className="font-mono text-xs text-cyan-300">{r.id}</span>
          <div className="min-w-0">
            <div className="text-sm text-zinc-200">{r.name}</div>
            <div className="text-[11px] font-mono text-zinc-500 mt-0.5">{MODULE_LABEL[r.module] || r.module} · <span className={SEV_CLS[r.severity]}>{r.severity}</span> · {r.location}</div>
            <code className="block mt-1.5 text-xs font-mono text-red-300 bg-red-500/[0.07] border border-red-500/20 px-2 py-1 rounded-sm break-all">{r.matched}</code>
          </div>
          <span className="font-mono text-sm text-zinc-100 tabular-nums">+{r.score}</span>
        </div>
      ))}
    </div>
  );
}

export default function EventInspector({ id, showOpen }) {
  const api = useApi();
  const { data: e, error } = useLoad(() => api.get(`/events/${id}`).then((r) => r.data), [id]);
  if (error) return <Empty>{error}</Empty>;
  if (!e) return <Empty>Loading…</Empty>;

  const copy = (txt, label) => { navigator.clipboard.writeText(txt); toast.success(`${label} copied`); };
  const exportJson = () => {
    const blob = new Blob([JSON.stringify(e.ecs, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `waf-event-${e.id}.json`;
    a.click();
  };

  return (
    <div data-testid="event-inspector" className="flex flex-col gap-4 fade-up">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="font-mono text-sm text-zinc-100 break-all"><span className="text-cyan-300">{e.method}</span> {e.path}{e.query && <span className="text-zinc-500">?{e.query}</span>}</div>
          <div className="text-[11px] font-mono text-zinc-500 mt-1">{fmtDate(e.ts)} · {e.site} · {e.latency_ms}ms · HTTP {e.status_code} · {e.source}</div>
        </div>
        <div className="flex items-center gap-2">
          {e.honeypot && <Tag honey>honeypot</Tag>}
          <VerdictBadge verdict={e.verdict} testId="inspector-verdict" />
          <ActionBadge action={e.action} />
        </div>
      </div>

      <div className="grid grid-cols-3 gap-2">
        <div data-testid="inspector-score-gauge" className="bg-[#080c10] border border-white/[0.08] rounded-sm p-3">
          <Micro>anomaly score</Micro>
          <div className={cn("font-mono text-2xl font-semibold tabular-nums", e.score >= e.threshold ? "text-red-400" : e.score > 0 ? "text-amber-400" : "text-emerald-400")}>
            {e.score}<span className="text-sm text-zinc-500"> / {e.threshold}</span>
          </div>
        </div>
        <div className="bg-[#080c10] border border-white/[0.08] rounded-sm p-3 min-w-0">
          <Micro>source</Micro>
          <Link to={`/attackers?ip=${e.client_ip}`} data-testid="inspector-ip-link" className="font-mono text-sm text-zinc-100 hover:text-emerald-300 transition-colors block truncate">{e.client_ip}</Link>
          <div className="text-[11px] text-zinc-500 truncate">{e.country} · {e.country_name}</div>
        </div>
        <div className="bg-[#080c10] border border-white/[0.08] rounded-sm p-3 min-w-0">
          <Micro>ip tags</Micro>
          <div className="flex flex-wrap gap-1 mt-1">
            {e.ip_tags.length ? e.ip_tags.map((t) => <Tag key={t} honey={t.includes("honeypot")}>{t}</Tag>) : <span className="text-xs text-zinc-500">none</span>}
            {e.tools.map((t) => <Tag key={t} className="text-red-300 bg-red-500/10 border-red-500/30">{t}</Tag>)}
          </div>
        </div>
      </div>

      {Object.keys(e.explanations).length > 0 && (
        <div data-testid="inspector-explanation" className="border-l-2 border-amber-500/60 bg-amber-500/[0.04] px-4 py-3 flex flex-col gap-2">
          {Object.entries(e.explanations).map(([m, txt]) => (
            <p key={m} className="text-sm text-zinc-300 leading-relaxed"><span className="font-mono text-[11px] text-amber-400 mr-2 uppercase">{MODULE_LABEL[m] || m}</span>{txt}</p>
          ))}
          <p className="text-[11px] text-zinc-500">Mode: {e.mode}. Action taken: <span className="text-zinc-300 font-mono">{e.action}</span>{e.jail_reason ? ` · IP jailed now (${e.jail_reason})` : ""}. Enforcing modules scored {e.enforced_score ?? e.score}{e.outbound_score ? ` · response leakage score ${e.outbound_score}` : ""}.</p>
        </div>
      )}

      <Tabs defaultValue="rules">
        <TabsList className="bg-[#080c10] border border-white/[0.08] rounded-sm h-9">
          <TabsTrigger value="rules" data-testid="inspector-tab-rules" className="text-xs font-mono rounded-sm">Detections ({e.rules.length})</TabsTrigger>
          <TabsTrigger value="raw" data-testid="inspector-tab-raw" className="text-xs font-mono rounded-sm">Raw</TabsTrigger>
          <TabsTrigger value="ecs" data-testid="inspector-tab-ecs" className="text-xs font-mono rounded-sm">SIEM event</TabsTrigger>
        </TabsList>
        <TabsContent value="rules" className="mt-3 flex flex-col gap-3">
          <RulesTable rules={e.rules} />
          {e.outbound_rules?.length > 0 && <><Micro>response leakage (outbound)</Micro><RulesTable rules={e.outbound_rules} /></>}
        </TabsContent>
        <TabsContent value="raw" className="mt-3 flex flex-col gap-3">
          <Code testId="inspector-raw-request" className="max-h-80 text-zinc-300">{rawRequest(e)}</Code>
          {e.rate && <div className="text-[11px] font-mono text-zinc-500">rate window: {e.rate.count} req / {e.rate.window}s (limit {e.rate.limit})</div>}
        </TabsContent>
        <TabsContent value="ecs" className="mt-3"><Code className="max-h-96">{JSON.stringify(e.ecs, null, 2)}</Code></TabsContent>
      </Tabs>

      <div className="flex flex-wrap gap-2">
        <button data-testid="inspector-copy-curl-button" onClick={() => copy(curlOf(e), "curl command")} className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1.5 border border-white/10 rounded-sm text-zinc-300 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors"><Copy className="w-3.5 h-3.5" />Copy as curl</button>
        <button data-testid="inspector-export-json-button" onClick={exportJson} className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1.5 border border-white/10 rounded-sm text-zinc-300 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors"><Download className="w-3.5 h-3.5" />Export JSON</button>
        {showOpen && <Link to={`/events/${e.id}`} data-testid="inspector-open-full" className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1.5 border border-white/10 rounded-sm text-zinc-300 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors"><ExternalLink className="w-3.5 h-3.5" />Open full view</Link>}
      </div>
    </div>
  );
}
