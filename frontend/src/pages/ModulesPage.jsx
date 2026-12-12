import { useState } from "react";
import { Save, Loader2 } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { Slider } from "@/components/ui/slider";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useApi, useLoad } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Micro, Empty } from "@/components/soc";
import { useProfile, ProfilePicker } from "@/components/profile";
import { cn } from "@/lib/utils";

const ORDER = ["sqli", "xss", "traversal", "cmdi", "injection", "protocol", "ratelimit", "bot", "iplists"];
const CARD_ID = { sqli: "sqli", xss: "xss", traversal: "traversal", cmdi: "cmd-injection", ratelimit: "rate-limit", bot: "bad-bot", iplists: "ip-lists", injection: "code-injection", protocol: "protocol" };
const PL_LABEL = ["", "PL1 · low noise", "PL2 · stricter", "PL3 · paranoid", "PL4 · max"];

function ModuleCard({ id, name, cfg, rules, onChange, children }) {
  const active = rules.filter((r) => r.paranoia <= cfg.paranoia);
  return (
    <div data-testid={`module-card-${CARD_ID[id]}`} className={cn("bg-[#0d131a] border rounded-sm p-4 flex flex-col gap-4 transition-colors", cfg.enabled ? "border-white/[0.08]" : "border-white/[0.04] opacity-60")}>
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="text-sm font-medium text-zinc-100">{name}</div>
          <div className="text-[11px] font-mono text-zinc-500 mt-0.5">{active.length}/{rules.length} rules active</div>
        </div>
        <Switch data-testid={`module-enable-${id}`} checked={cfg.enabled} onCheckedChange={(v) => onChange({ ...cfg, enabled: v })} />
      </div>
      <div>
        <div className="flex justify-between"><Micro>paranoia</Micro><span className="text-[11px] font-mono text-zinc-300">{PL_LABEL[cfg.paranoia]}</span></div>
        <Slider data-testid={`module-paranoia-${id}`} className="mt-2" min={1} max={4} step={1} value={[cfg.paranoia]} onValueChange={([v]) => onChange({ ...cfg, paranoia: v })} />
      </div>
      <div>
        <div className="flex justify-between"><Micro>score weight</Micro><span className="text-[11px] font-mono text-zinc-300">×{cfg.weight.toFixed(1)}</span></div>
        <Slider data-testid={`module-weight-${id}`} className="mt-2" min={0} max={5} step={0.5} value={[cfg.weight]} onValueChange={([v]) => onChange({ ...cfg, weight: v })} />
      </div>
      <label className="flex items-center justify-between text-xs text-zinc-400">
        <span>enforce (counts toward blocking)</span>
        <Switch data-testid={`module-enforce-${id}`} checked={cfg.enforce !== false} onCheckedChange={(v) => onChange({ ...cfg, enforce: v })} />
      </label>
      {children}
      <details className="group">
        <summary className="text-[11px] font-mono text-zinc-500 cursor-pointer hover:text-zinc-300 transition-colors">rule preview</summary>
        <div className="mt-2 flex flex-col gap-1.5 max-h-48 overflow-auto soc-scroll">
          {rules.map((r) => (
            <div key={r.id} className={cn("text-[11px] font-mono", r.paranoia <= cfg.paranoia ? "text-zinc-300" : "text-zinc-600 line-through")}>
              <span className="text-cyan-300">{r.id}</span> PL{r.paranoia} {r.severity} · {r.name}
              <div className="text-zinc-600 truncate" title={r.pattern}>{r.pattern}</div>
            </div>
          ))}
        </div>
      </details>
    </div>
  );
}

const lines = (arr) => (arr || []).join("\n");
const unlines = (s) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

export default function ModulesPage() {
  const api = useApi();
  const { sites } = useSites();
  const [profile, setProfile] = useState("default");
  const { settings: s, setSettings, save, saving } = useProfile(profile);
  const { data: catalog } = useLoad(() => api.get("/rules").then((r) => r.data), []);
  const site = sites.find((x) => x.slug === profile);
  const locked = site && site.use_default_profile;
  const [lists, setLists] = useState(null);

  if (!s || !catalog) return <><PageTitle title="Detection modules" /><Empty>Loading…</Empty></>;
  const ls = lists && lists.profile === profile ? lists : { profile, allow: lines(s.ip_allow), block: lines(s.ip_block), country: (s.country_block || []).join(", ") };
  const setMod = (m, cfg) => setSettings({ ...s, modules: { ...s.modules, [m]: cfg } });
  const onSave = () => save({ ...s, ip_allow: unlines(ls.allow), ip_block: unlines(ls.block), country_block: unlines(ls.country) });

  return (
    <>
      <PageTitle title="Detection modules" sub="Each module is an independent pipeline stage that adds to the request's anomaly score (OWASP CRS model). Severity points: critical 5 · error 4 · warning 3 · notice 2, multiplied by the module weight."
        right={<button data-testid="modules-save-button" disabled={saving || locked} onClick={onSave} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-40 transition-colors">{saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}Save profile</button>} />
      <ProfilePicker profile={profile} setProfile={setProfile} />

      <Panel title="anomaly scoring">
        <div className="grid sm:grid-cols-3 gap-6">
          <div>
            <Micro>would-block threshold</Micro>
            <Input data-testid="threshold-input" type="number" min={1} value={s.threshold} onChange={(e) => setSettings({ ...s, threshold: Number(e.target.value) })} className="mt-2 font-mono bg-[#080c10] border-white/10 rounded-sm" />
            <p className="text-[11px] text-zinc-500 mt-1.5">score ≥ threshold → WOULD BLOCK · 0 &lt; score &lt; threshold → SUSPICIOUS</p>
          </div>
          <div className="sm:col-span-2">
            <Micro>mode</Micro>
            <div className="mt-2 flex items-center gap-3 text-sm"><span data-testid="modules-mode-badge" className={`px-2 py-1 font-mono text-xs border rounded-sm ${s.mode === "enforce" ? "border-red-500/40 text-red-400 bg-red-500/10" : "border-amber-500/30 text-amber-400 bg-amber-500/10"}`}>{s.mode === "enforce" ? "ENFORCE" : "DETECT"}</span><span className="text-zinc-400">Change it on the Enforcement page. Modules with "enforce" off still score and log, but never cause a block (handy while tuning one module).</span></div>
          </div>
        </div>
      </Panel>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {ORDER.map((m) => (
          <ModuleCard key={m} id={m} name={catalog.modules[m]} cfg={s.modules[m]} rules={catalog.rules.filter((r) => r.module === m)} onChange={(cfg) => setMod(m, cfg)}>
            {m === "ratelimit" && (
              <div className="grid grid-cols-2 gap-2">
                <div><Micro>requests</Micro><Input data-testid="ratelimit-limit-input" type="number" value={s.rate_limit.limit} onChange={(e) => setSettings({ ...s, rate_limit: { ...s.rate_limit, limit: Number(e.target.value) } })} className="mt-1 h-8 font-mono bg-[#080c10] border-white/10 rounded-sm" /></div>
                <div><Micro>per seconds</Micro><Input data-testid="ratelimit-window-input" type="number" value={s.rate_limit.window} onChange={(e) => setSettings({ ...s, rate_limit: { ...s.rate_limit, window: Number(e.target.value) } })} className="mt-1 h-8 font-mono bg-[#080c10] border-white/10 rounded-sm" /></div>
              </div>
            )}
            {m === "iplists" && (
              <div className="flex flex-col gap-2">
                <div><Micro>allow list (skips inspection)</Micro><Textarea data-testid="ip-allow-input" value={ls.allow} onChange={(e) => setLists({ ...ls, allow: e.target.value })} placeholder="203.0.113.7&#10;198.51.100.0/24" rows={2} className="mt-1 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></div>
                <div><Micro>block list</Micro><Textarea data-testid="ip-block-input" value={ls.block} onChange={(e) => setLists({ ...ls, block: e.target.value })} placeholder="185.220.101.0/24" rows={2} className="mt-1 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></div>
                <div><Micro>blocked countries (ISO codes)</Micro><Input data-testid="country-block-input" value={ls.country} onChange={(e) => setLists({ ...ls, country: e.target.value })} placeholder="RU, CN, KP" className="mt-1 h-8 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></div>
              </div>
            )}
          </ModuleCard>
        ))}
      </div>
    </>
  );
}
