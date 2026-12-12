import { useState } from "react";
import { Save, Loader2, ShieldCheck, Eye } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Micro, Empty } from "@/components/soc";
import { useProfile, ProfilePicker } from "@/components/profile";
import { cn } from "@/lib/utils";

const csv = (a) => (a || []).join(", ");
const uncsv = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);

function Field({ label, children, hint }) {
  return <div><Micro className="mb-1.5">{label}</Micro>{children}{hint && <p className="text-[11px] text-zinc-500 mt-1">{hint}</p>}</div>;
}

function Num({ value, onChange, testId, step = 1 }) {
  return <Input data-testid={testId} type="number" step={step} value={value} onChange={(e) => onChange(Number(e.target.value))} className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" />;
}

function ModeCard({ active, onClick, icon: Icon, title, text, tone, testId }) {
  return (
    <button data-testid={testId} onClick={onClick} className={cn("text-left p-4 rounded-sm border transition-colors flex gap-3", active ? (tone === "red" ? "border-red-500/50 bg-red-500/[0.07]" : "border-amber-500/50 bg-amber-500/[0.07]") : "border-white/[0.08] hover:border-white/20")}>
      <Icon className={cn("w-5 h-5 mt-0.5 shrink-0", tone === "red" ? "text-red-400" : "text-amber-400")} />
      <div><div className="text-sm font-medium text-zinc-100">{title}</div><p className="text-xs text-zinc-400 mt-1 leading-relaxed">{text}</p></div>
    </button>
  );
}

export default function PolicyPage() {
  const { sites } = useSites();
  const [profile, setProfile] = useState("default");
  const { settings: s, setSettings, save, saving } = useProfile(profile);
  const [txt, setTxt] = useState(null);
  const locked = sites.find((x) => x.slug === profile)?.use_default_profile;
  if (!s) return <><PageTitle title="Enforcement policy" /><Empty>Loading…</Empty></>;

  const t = txt && txt.profile === profile ? txt : { profile, methods: csv(s.protocol.allowed_methods), ext: csv(s.protocol.restricted_extensions), ctypes: csv(s.protocol.allowed_content_types) };
  const set = (k, patch) => setSettings({ ...s, [k]: { ...s[k], ...patch } });
  const onSave = () => save({ ...s, protocol: { ...s.protocol, allowed_methods: uncsv(t.methods), restricted_extensions: uncsv(t.ext), allowed_content_types: uncsv(t.ctypes) } });

  return (
    <>
      <PageTitle title="Enforcement policy" sub="Decide what happens when the WAF is sure: block the request, jail the IP, slow it down, withhold leaking responses. Start in Detect, tune until legitimate traffic is clean, then Enforce."
        right={<button data-testid="policy-save-button" disabled={saving || locked} onClick={onSave} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-40 transition-colors">{saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}Save policy</button>} />
      <ProfilePicker profile={profile} setProfile={setProfile} />

      <Panel title="mode">
        <div className="grid md:grid-cols-2 gap-3">
          <ModeCard testId="mode-detect" active={s.mode === "detect"} onClick={() => setSettings({ ...s, mode: "detect" })} icon={Eye} tone="amber" title="Detect only (log)" text="Everything is inspected, scored and logged as would-block / would-jail, but every request still reaches the site." />
          <ModeCard testId="mode-enforce" active={s.mode === "enforce"} onClick={() => setSettings({ ...s, mode: "enforce" })} icon={ShieldCheck} tone="red" title="Enforce (block)" text="Requests whose score from enforcing modules reaches the threshold get a 403, jailed IPs are refused, and leaking responses are withheld. Per-module enforce switches live on Detection Modules." />
        </div>
      </Panel>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Panel title="ip jail (auto-ban)" right={<Switch data-testid="jail-enable-switch" checked={s.jail.enabled} onCheckedChange={(v) => set("jail", { enabled: v })} />}>
          <div className="grid grid-cols-2 gap-4">
            <Field label="jail duration (minutes)"><Num testId="jail-minutes-input" value={s.jail.minutes} onChange={(v) => set("jail", { minutes: v })} /></Field>
            <Field label="tarpit delay (seconds)" hint="Jailed IPs wait this long before their 403 (max 10)"><Num testId="jail-tarpit-input" step={0.5} value={s.jail.tarpit_seconds} onChange={(v) => set("jail", { tarpit_seconds: v })} /></Field>
            <label className="flex items-center gap-2 text-sm text-zinc-300"><Switch data-testid="jail-on-honeypot" checked={s.jail.on_honeypot} onCheckedChange={(v) => set("jail", { on_honeypot: v })} />jail honeypot visitors</label>
            <label className="flex items-center gap-2 text-sm text-zinc-300"><Switch data-testid="jail-on-ratelimit" checked={s.jail.on_ratelimit} onCheckedChange={(v) => set("jail", { on_ratelimit: v })} />jail rate-limit offenders</label>
          </div>
          <p className="text-[11px] text-zinc-500 mt-3">Jail is per IP across all sites. See and release jailed IPs on Attackers.</p>
        </Panel>

        <Panel title="response inspection (data leakage)" right={<Switch data-testid="outbound-enable-switch" checked={s.outbound.enabled} onCheckedChange={(v) => set("outbound", { enabled: v })} />}>
          <Field label="outbound threshold" hint="SQL errors, /etc/passwd, command output, stack traces, private keys and directory listings in a response add to a separate outbound score. In Enforce mode, reaching it withholds the response."><Num testId="outbound-threshold-input" value={s.outbound.threshold} onChange={(v) => set("outbound", { threshold: v })} /></Field>
          <label className="flex items-center gap-2 text-sm text-zinc-300 mt-4"><Switch data-testid="harden-headers-switch" checked={s.harden_headers} onCheckedChange={(v) => setSettings({ ...s, harden_headers: v })} />add security headers and strip Server / X-Powered-By</label>
        </Panel>

        <Panel title="http protocol limits" className="xl:col-span-2">
          <div className="grid sm:grid-cols-3 gap-4">
            <Field label="max body (KB)"><Num testId="proto-max-body" value={s.protocol.max_body_kb} onChange={(v) => set("protocol", { max_body_kb: v })} /></Field>
            <Field label="max arguments"><Num testId="proto-max-args" value={s.protocol.max_args} onChange={(v) => set("protocol", { max_args: v })} /></Field>
            <Field label="max header bytes"><Num testId="proto-max-headers" value={s.protocol.max_header_bytes} onChange={(v) => set("protocol", { max_header_bytes: v })} /></Field>
            <Field label="allowed methods"><Input data-testid="proto-methods" value={t.methods} onChange={(e) => setTxt({ ...t, methods: e.target.value })} className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></Field>
            <Field label="restricted extensions"><Input data-testid="proto-extensions" value={t.ext} onChange={(e) => setTxt({ ...t, ext: e.target.value })} className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></Field>
            <Field label="allowed body content-types (PL2)"><Input data-testid="proto-ctypes" value={t.ctypes} onChange={(e) => setTxt({ ...t, ctypes: e.target.value })} className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" /></Field>
          </div>
          <p className="text-[11px] text-zinc-500 mt-3">Always checked when the protocol module is on: request smuggling (Content-Length + Transfer-Encoding), CRLF injection, null bytes, and httpoxy / X-Original-URL headers.</p>
        </Panel>
      </div>
    </>
  );
}
