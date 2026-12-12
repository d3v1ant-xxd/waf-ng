import { useState } from "react";
import { Plus, Save, Loader2, Trash2 } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Micro, Empty } from "@/components/soc";
import { useProfile, ProfilePicker } from "@/components/profile";

const SEVS = ["critical", "error", "warning", "notice"];
const TARGETS = ["any", "path", "args", "headers", "body"];

function Pick({ value, options, onChange, testId }) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger data-testid={testId} className="h-9 text-xs font-mono bg-[#080c10] border-white/10 rounded-sm"><SelectValue /></SelectTrigger>
      <SelectContent className="bg-[#0d131a] border-white/10">{options.map((o) => <SelectItem key={o} value={o}>{o}</SelectItem>)}</SelectContent>
    </Select>
  );
}

export default function CustomRulesPage() {
  const { sites } = useSites();
  const [profile, setProfile] = useState("default");
  const { settings: s, setSettings, save, saving } = useProfile(profile);
  const locked = sites.find((x) => x.slug === profile)?.use_default_profile;
  if (!s) return <><PageTitle title="Custom rules" /><Empty>Loading…</Empty></>;
  const rules = s.custom_rules || [];
  const setRules = (r) => setSettings({ ...s, custom_rules: r });
  const upd = (i, patch) => setRules(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const nextId = () => String(Math.max(990000, ...rules.map((r) => Number(r.id))) + 1);
  const add = () => setRules([...rules, { id: nextId(), name: "Virtual patch", pattern: "", severity: "critical", target: "args", enabled: true }]);

  return (
    <>
      <PageTitle title="Custom rules" sub="Virtual patches: your own regex rules for a specific weakness (for example a vulnerable parameter) until the code is fixed. Patterns are matched case-insensitively against the same normalised input the built-in modules see."
        right={<button data-testid="custom-rules-save-button" disabled={saving || locked} onClick={() => save(s)} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-40 transition-colors">{saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}Save rules</button>} />
      <ProfilePicker profile={profile} setProfile={setProfile} />
      <Panel title={`rules · ${rules.length}`} right={<button data-testid="custom-rule-add" onClick={add} className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1.5 border border-white/10 rounded-sm text-zinc-300 hover:text-emerald-300 hover:border-emerald-500/40 transition-colors"><Plus className="w-3.5 h-3.5" />Add rule</button>}>
        {rules.length === 0 ? <Empty>No custom rules. Example: block any "debug=1" argument with pattern <span className="text-zinc-300">debug=1|^1$</span> on target args.</Empty> : (
          <div className="flex flex-col gap-3">
            {rules.map((r, i) => (
              <div key={i} data-testid={`custom-rule-${r.id}`} className="grid grid-cols-12 gap-2 items-end border border-white/[0.06] rounded-sm p-3 bg-[#080c10]">
                <div className="col-span-6 sm:col-span-2"><Micro className="mb-1">id (990000-999999)</Micro><Input value={r.id} onChange={(e) => upd(i, { id: e.target.value })} className="h-9 font-mono text-xs bg-[#0d131a] border-white/10 rounded-sm" /></div>
                <div className="col-span-6 sm:col-span-3"><Micro className="mb-1">name</Micro><Input data-testid={`custom-rule-name-${i}`} value={r.name} onChange={(e) => upd(i, { name: e.target.value })} className="h-9 text-xs bg-[#0d131a] border-white/10 rounded-sm" /></div>
                <div className="col-span-12 sm:col-span-4"><Micro className="mb-1">regex pattern</Micro><Input data-testid={`custom-rule-pattern-${i}`} value={r.pattern} onChange={(e) => upd(i, { pattern: e.target.value })} placeholder="e.g. \.\./|cmd=" className="h-9 font-mono text-xs bg-[#0d131a] border-white/10 rounded-sm text-red-200" /></div>
                <div className="col-span-4 sm:col-span-1"><Micro className="mb-1">severity</Micro><Pick value={r.severity} options={SEVS} onChange={(v) => upd(i, { severity: v })} testId={`custom-rule-sev-${i}`} /></div>
                <div className="col-span-4 sm:col-span-1"><Micro className="mb-1">target</Micro><Pick value={r.target} options={TARGETS} onChange={(v) => upd(i, { target: v })} testId={`custom-rule-target-${i}`} /></div>
                <div className="col-span-4 sm:col-span-1 flex items-center justify-end gap-3 h-9">
                  <Switch checked={r.enabled} onCheckedChange={(v) => upd(i, { enabled: v })} />
                  <button onClick={() => setRules(rules.filter((_, j) => j !== i))} data-testid={`custom-rule-delete-${i}`} className="text-zinc-500 hover:text-red-400 transition-colors"><Trash2 className="w-4 h-4" /></button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}
