import { useEffect, useState } from "react";
import { Zap, Shuffle, Loader2, ExternalLink, Flame } from "lucide-react";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useApi, useLoad, errMsg, wafUrl } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Micro, VerdictBadge, Code, Empty, Tag, MODULE_LABEL } from "@/components/soc";
import { cn } from "@/lib/utils";

const CATS = ["sqli", "xss", "traversal", "cmdi", "injection", "protocol", "bot", "honeypot", "clean"];
const CAT_LABEL = { ...MODULE_LABEL, clean: "CLEAN" };
const EMPTY = { method: "GET", path: "/search", query: "q=drill", body: "", user_agent: "", source_ip: "" };

function Result({ res }) {
  const e = res.event;
  return (
    <div className="flex flex-col gap-4 fade-up" data-testid="playground-result">
      <div className="flex flex-wrap items-center gap-3">
        <span data-testid="playground-result-verdict">{e.honeypot ? <Tag honey>honeypot · {e.verdict.replace("_", " ")}</Tag> : <VerdictBadge verdict={e.verdict} />}</span>
        <span className="font-mono text-[11px] text-zinc-400" data-testid="playground-result-action">action: {e.action}</span>
        <span data-testid="playground-score-badge" className="font-mono text-sm text-zinc-100">score {e.score} / {e.threshold}</span>
        <span className="font-mono text-[11px] text-zinc-500">HTTP {res.response.status} · {e.latency_ms}ms · from {e.client_ip} ({e.country})</span>
      </div>
      {e.outbound_rules?.length > 0 && <div className="text-xs text-pink-300 font-mono">response leakage: {e.outbound_rules.map((r) => `${r.id} ${r.name}`).join(" · ")}</div>}
      {e.rules.length ? (
        <div className="flex flex-col gap-1.5">
          {e.rules.map((r) => (
            <div key={r.id} className="flex items-start gap-3 text-xs">
              <span className="font-mono text-cyan-300 w-14 shrink-0">{r.id}</span>
              <span className="text-zinc-300 flex-1">{r.name} <span className="font-mono text-red-300 break-all">“{r.matched}”</span></span>
              <span className="font-mono text-zinc-100">+{r.score}</span>
            </div>
          ))}
        </div>
      ) : <p className="text-sm text-emerald-400">No module fired. Try raising the paranoia level or an evasion trick.</p>}
      <div>
        <Micro className="mb-2">what the client got back</Micro>
        <div className="grid md:grid-cols-2 gap-3">
          <iframe title="response preview" sandbox="" srcDoc={res.response.body} data-testid="playground-response-preview" className="w-full h-72 bg-white rounded-sm border border-white/10" />
          <Code className="h-72 text-zinc-400">{res.response.body}</Code>
        </div>
        <p className="text-[11px] text-zinc-500 mt-1.5">The preview is sandboxed: scripts are disabled, so reflected XSS shows up as markup without running.</p>
      </div>
    </div>
  );
}

export default function PlaygroundPage() {
  const api = useApi();
  const { sites, site: globalSite } = useSites();
  const attached = sites.filter((s) => s.attached);
  const [target, setTarget] = useState("");
  const [form, setForm] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const { data } = useLoad(() => api.get("/playground/presets").then((r) => r.data), []);

  useEffect(() => {
    if (!target && attached.length) setTarget(attached.find((s) => s.slug === globalSite)?.slug || attached[0].slug);
  }, [attached, target, globalSite]);

  const set = (k) => (e) => setForm({ ...form, [k]: e.target ? e.target.value : e });
  const pick = (p) => setForm({ method: p.method, path: p.path, query: p.query, body: p.body, user_agent: p.ua, source_ip: form.source_ip });
  const randomIp = () => data && setForm({ ...form, source_ip: data.sample_ips[Math.floor(Math.random() * data.sample_ips.length)] });

  const fire = async () => {
    if (!target) return toast.error("Attach a site first");
    setBusy(true);
    try { setRes((await api.post("/playground/fire", { site: target, ...form })).data); }
    catch (e) { toast.error(errMsg(e)); }
    finally { setBusy(false); }
  };
  const burst = async () => {
    if (!target) return toast.error("Attach a site first");
    setBusy(true);
    try { const r = await api.post("/playground/burst", { site: target }); toast.success(`${r.data.fired} attacks fired from ${data.sample_ips.length} simulated IPs. Check the live feed.`); }
    catch (e) { toast.error(errMsg(e)); }
    finally { setBusy(false); }
  };
  const liveUrl = target ? wafUrl(target, form.path) + (form.query ? `?${form.query}` : "") : "";

  return (
    <>
      <PageTitle title="Attack playground" sub="Fire sample payloads through the WAF at any attached site. Requests take the same path as real traffic: inspect → score → forward → log."
        right={<button data-testid="playground-burst-button" onClick={burst} disabled={busy} className="inline-flex items-center gap-2 text-sm px-4 py-2 border border-red-500/40 text-red-300 rounded-sm hover:bg-red-500/10 disabled:opacity-40 transition-colors"><Flame className="w-4 h-4" />Fire full attack burst</button>} />
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <Panel className="lg:col-span-4" title="payload presets" bodyClass="p-3">
          {!data ? <Empty>Loading…</Empty> : (
            <div data-testid="playground-preset-select" className="flex flex-col gap-4 max-h-[70vh] overflow-auto soc-scroll pr-1">
              {CATS.map((c) => (
                <div key={c}>
                  <Micro className={cn("mb-1.5", c === "honeypot" && "text-pink-400")}>{CAT_LABEL[c]}</Micro>
                  <div className="flex flex-col gap-1">
                    {data.presets.filter((p) => p.category === c).map((p) => (
                      <button key={p.id} data-testid={`preset-${p.id}`} onClick={() => pick(p)} className="text-left px-2.5 py-1.5 rounded-sm text-xs text-zinc-300 hover:bg-white/[0.04] hover:text-zinc-100 border border-transparent hover:border-white/10 transition-colors">
                        {p.label}<div className="font-mono text-[10px] text-zinc-500 truncate">{p.method} {p.path}{p.query ? "?" + p.query : ""}</div>
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
        <div className="lg:col-span-8 flex flex-col gap-6">
          <Panel title="request builder">
            <div className="grid grid-cols-12 gap-3">
              <div className="col-span-12 sm:col-span-4">
                <Micro className="mb-1.5">target site</Micro>
                <Select value={target} onValueChange={setTarget}>
                  <SelectTrigger data-testid="playground-site-select" className="h-9 text-xs font-mono bg-[#080c10] border-white/10 rounded-sm"><SelectValue placeholder="No attached sites" /></SelectTrigger>
                  <SelectContent className="bg-[#0d131a] border-white/10">{attached.map((s) => <SelectItem key={s.slug} value={s.slug}>{s.name}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <div className="col-span-4 sm:col-span-2">
                <Micro className="mb-1.5">method</Micro>
                <Select value={form.method} onValueChange={set("method")}>
                  <SelectTrigger data-testid="playground-method-select" className="h-9 text-xs font-mono bg-[#080c10] border-white/10 rounded-sm"><SelectValue /></SelectTrigger>
                  <SelectContent className="bg-[#0d131a] border-white/10">{["GET", "POST", "PUT", "DELETE", "TRACE", "PROPFIND"].map((m) => <SelectItem key={m} value={m}>{m}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <div className="col-span-8 sm:col-span-6">
                <Micro className="mb-1.5">path</Micro>
                <Input data-testid="playground-target-endpoint-input" value={form.path} onChange={set("path")} className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" />
              </div>
              <div className="col-span-12">
                <Micro className="mb-1.5">query string</Micro>
                <Input data-testid="playground-payload-input" value={form.query} onChange={set("query")} placeholder="q=' OR 1=1 --" className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm text-red-200" />
              </div>
              <div className="col-span-12">
                <Micro className="mb-1.5">form body (POST)</Micro>
                <Textarea data-testid="playground-body-input" value={form.body} onChange={set("body")} rows={2} placeholder="username=admin'--&password=x" className="font-mono text-xs bg-[#080c10] border-white/10 rounded-sm text-red-200" />
              </div>
              <div className="col-span-12 sm:col-span-7">
                <Micro className="mb-1.5">user-agent (blank = browser, "-" = none)</Micro>
                <Input data-testid="playground-ua-input" value={form.user_agent} onChange={set("user_agent")} placeholder="Mozilla/5.0 …" className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" />
              </div>
              <div className="col-span-12 sm:col-span-5">
                <Micro className="mb-1.5">simulated source ip</Micro>
                <div className="flex gap-2">
                  <Input data-testid="playground-source-ip-input" value={form.source_ip} onChange={set("source_ip")} placeholder="your IP" className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" />
                  <button data-testid="playground-random-ip" onClick={randomIp} title="Random attacker IP" className="h-9 w-9 shrink-0 grid place-items-center border border-white/10 rounded-sm text-zinc-400 hover:text-emerald-300 transition-colors"><Shuffle className="w-3.5 h-3.5" /></button>
                </div>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3 mt-5">
              <button data-testid="playground-fire-button" onClick={fire} disabled={busy} className="inline-flex items-center gap-2 text-sm px-5 py-2 bg-red-500 text-white font-medium rounded-sm hover:bg-red-400 disabled:opacity-50 transition-colors">{busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4" />}Fire through WAF</button>
              {form.method === "GET" && liveUrl && <a href={liveUrl} target="_blank" rel="noreferrer" data-testid="playground-open-browser" className="inline-flex items-center gap-1.5 text-xs font-mono text-zinc-400 hover:text-emerald-300 transition-colors"><ExternalLink className="w-3.5 h-3.5" />open in a real browser tab</a>}
            </div>
          </Panel>
          <Panel title="verdict">{res ? <Result res={res} /> : <Empty>Pick a preset or craft a payload, then fire.</Empty>}</Panel>
        </div>
      </div>
    </>
  );
}
