import { useEffect, useState } from "react";
import { Download, Send, Save, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useApi, useLoad, errMsg, downloadFile } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Micro, Code, Tag } from "@/components/soc";

const btn = "inline-flex items-center gap-2 text-xs font-mono px-3 py-2 border border-white/10 rounded-sm text-zinc-200 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors disabled:opacity-40";

function Webhook() {
  const api = useApi();
  const [cfg, setCfg] = useState(null);
  const [busy, setBusy] = useState("");
  useEffect(() => { api.get("/integrations/webhook").then((r) => setCfg(r.data)); }, [api]);
  if (!cfg) return null;
  const save = async () => {
    setBusy("save");
    try { setCfg((await api.put("/integrations/webhook", cfg)).data); toast.success("Webhook saved"); } catch (e) { toast.error(errMsg(e)); } finally { setBusy(""); }
  };
  const test = async () => {
    setBusy("test");
    try {
      const r = (await api.post("/integrations/webhook/test")).data;
      r.delivered ? toast.success(`Test event delivered (HTTP ${r.status_code})`) : toast.error(`Delivery failed${r.status_code ? ` (HTTP ${r.status_code})` : r.error ? `: ${r.error}` : ""}`);
    } catch (e) { toast.error(errMsg(e)); } finally { setBusy(""); }
  };
  return (
    <Panel title="outgoing webhook" testId="webhook-panel" right={<div className="flex items-center gap-2"><span className="text-[11px] font-mono text-zinc-400">{cfg.enabled ? "on" : "off"}</span><Switch data-testid="webhook-enable-switch" checked={cfg.enabled} onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })} /></div>}>
      <p className="text-sm text-zinc-400 mb-4">POSTs each detection as one ECS JSON event to any URL: a Splunk HEC relay, Logstash/Graylog HTTP input, n8n, or a request bin for testing.</p>
      <div className="grid sm:grid-cols-12 gap-3">
        <div className="sm:col-span-8"><Micro className="mb-1">url</Micro><Input data-testid="webhook-url-input" value={cfg.url} onChange={(e) => setCfg({ ...cfg, url: e.target.value })} placeholder="https://siem.example.com/ingest" className="font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></div>
        <div className="sm:col-span-4"><Micro className="mb-1">send when</Micro>
          <Select value={cfg.min_verdict} onValueChange={(v) => setCfg({ ...cfg, min_verdict: v })}>
            <SelectTrigger data-testid="webhook-min-verdict" className="text-xs font-mono bg-[#080c10] border-white/10 rounded-sm"><SelectValue /></SelectTrigger>
            <SelectContent className="bg-[#0d131a] border-white/10"><SelectItem value="suspicious">Suspicious or worse</SelectItem><SelectItem value="would_block">Would block only</SelectItem></SelectContent>
          </Select>
        </div>
      </div>
      <div className="flex gap-2 mt-4">
        <button data-testid="webhook-save-button" onClick={save} disabled={!!busy} className={btn}>{busy === "save" ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}Save</button>
        <button data-testid="webhook-test-ping-button" onClick={test} disabled={!!busy || !cfg.url} className={btn}>{busy === "test" ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}Send test event</button>
      </div>
      <p className="text-[11px] text-zinc-500 mt-3">Honeypot hits are always sent. Private/internal URLs are refused.</p>
    </Panel>
  );
}

export default function IntegrationsPage() {
  const api = useApi();
  const { site } = useSites();
  const { data } = useLoad(() => api.get("/integrations/schema").then((r) => r.data), []);
  const { data: elog } = useLoad(() => api.get("/integrations/eventlog").then((r) => r.data), [], 10000);
  const dl = (url, name) => downloadFile(api, url, name).catch((e) => toast.error(errMsg(e)));

  return (
    <>
      <PageTitle title="SIEM & Wazuh" sub="The WAF detects; the SIEM collects, correlates and alerts. Every request becomes one structured JSON event with Elastic Common Schema (ECS) style field names, so Wazuh, Splunk, Elastic/OpenSearch or Graylog can read it with little mapping." />
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-7 flex flex-col gap-5">
          <Panel title="downloads">
            <div className="grid sm:grid-cols-2 gap-4">
              <div className="border border-white/[0.08] rounded-sm p-4 bg-[#080c10]">
                <div className="text-sm text-zinc-100 font-medium">Events (JSON lines)</div>
                <p className="text-xs text-zinc-500 mt-1 mb-3">Last 10,000 events{site ? ` for ${site}` : ""}, one ECS event per line. Load into any SIEM.</p>
                <button data-testid="download-jsonl-events-button" onClick={() => dl(`/export/events.jsonl${site ? `?site=${site}` : ""}`, "waf-lab-events.jsonl")} className={btn}><Download className="w-3.5 h-3.5" />events.jsonl</button>
              </div>
              <div className="border border-white/[0.08] rounded-sm p-4 bg-[#080c10]">
                <div className="text-sm text-zinc-100 font-medium">Wazuh rule pack</div>
                <p className="text-xs text-zinc-500 mt-1 mb-3">Decoder + rules 100200–100210, tagged with MITRE ATT&CK.</p>
                <div className="flex flex-wrap gap-2">
                  <button data-testid="download-wazuh-decoders-button" onClick={() => dl("/integrations/wazuh/waf_lab_decoders.xml", "waf_lab_decoders.xml")} className={btn}><Download className="w-3.5 h-3.5" />decoders.xml</button>
                  <button data-testid="download-wazuh-rules-button" onClick={() => dl("/integrations/wazuh/waf_lab_rules.xml", "waf_lab_rules.xml")} className={btn}><Download className="w-3.5 h-3.5" />rules.xml</button>
                </div>
              </div>
            </div>
            <div className="mt-5 overflow-x-auto soc-scroll">
              <table className="w-full text-xs">
                <thead><tr className="text-[10px] font-mono uppercase tracking-[0.14em] text-zinc-500 text-left border-b border-white/[0.08]"><th className="py-2 font-normal">rule</th><th className="font-normal">level</th><th className="font-normal">fires on</th><th className="font-normal">mitre</th></tr></thead>
                <tbody className="font-mono text-zinc-300">
                  {[["100201", 5, "suspicious", "-"], ["100202", 10, "would block", "T1190"], ["100203", 12, "honeypot hit", "T1595.003"], ["100204", 12, "scanner tool", "T1595.002"],
                    ["100205-08", "10-12", "sqli / xss / traversal / cmdi", "T1190 T1189 T1083 T1059"], ["100209", 7, "rate limit", "T1110"], ["100210", 13, "5+ attacks / 2 min same IP", "T1190"]].map((r) => (
                    <tr key={r[0]} className="border-b border-white/[0.04]"><td className="py-1.5 text-cyan-300">{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td className="text-zinc-500">{r[3]}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
          <Webhook />
          <Panel title="routes into wazuh">
            <div className="flex flex-col gap-5 text-sm text-zinc-400">
              <div>
                <div className="flex items-center gap-2 text-zinc-100 font-medium">1 · Agent tails the live event log <Tag>most common</Tag><Tag>available now</Tag></div>
                <p className="mt-1 mb-2">Every event is appended as one JSON line (rotates at 50 MB, keeps 3). With Docker the file is <span className="font-mono text-zinc-300">./data/logs/events.jsonl</span> on your machine.</p>
                <div data-testid="eventlog-status" className="text-[11px] font-mono mb-2 text-zinc-500">{elog ? (elog.enabled ? <>writing to <span className="text-zinc-300">{elog.path}</span> · {(elog.size_bytes / 1024).toFixed(1)} KB</> : "EVENT_LOG_PATH not set: file logging off") : "…"}</div>
                {data && <Code className="text-zinc-300">{data.localfile}</Code>}
              </div>
              <div>
                <div className="flex items-center gap-2 text-zinc-100 font-medium">2 · Syslog to the manager <Tag className="text-zinc-400 bg-white/5 border-white/10">not built yet</Tag></div>
                <p className="mt-1 mb-2">The WAF sends each event to the manager's remote syslog listener on 514/TCP. Your manager must be reachable from the internet and allow this host.</p>
                {data && <Code className="text-zinc-300">{data.syslog}</Code>}
              </div>
              <div>
                <div className="flex items-center gap-2 text-zinc-100 font-medium">3 · Pull / export <Tag>available now</Tag></div>
                <p className="mt-1">Download events.jsonl above, copy it to the manager and point a localfile block at it, or replay it with <span className="font-mono text-zinc-300">wazuh-logtest</span> to try the rules.</p>
              </div>
            </div>
          </Panel>
        </div>
        <Panel className="xl:col-span-5 xl:sticky xl:top-20" title="event format · ECS style" testId="event-schema-panel">
          {data && <Code className="max-h-[75vh]">{JSON.stringify(data.sample, null, 2)}</Code>}
        </Panel>
      </div>
    </>
  );
}
