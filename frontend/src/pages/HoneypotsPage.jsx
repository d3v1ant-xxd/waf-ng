import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus, X, Save, ExternalLink, Loader2 } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { useApi, useLoad, wafUrl, fmtDate } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Micro, Empty, Tag } from "@/components/soc";
import { useProfile, ProfilePicker } from "@/components/profile";

const DECOY_NOTES = {
  "/admin": "Fake staff login that always fails after a 3s delay",
  "/wp-login.php": "Fake WordPress login, slow fail",
  "/phpmyadmin": "Fake phpMyAdmin login, slow fail",
  "/.env": "Fake environment file with decoy DB/AWS/Stripe keys",
  "/.git/config": "Fake git config with a decoy deploy token",
  "/backup.sql": "Fake MySQL dump with decoy users and API keys",
  "/api/v1/users": "Fake JSON user list with decoy tokens",
};

export default function HoneypotsPage() {
  const api = useApi();
  const { sites, site: globalSite } = useSites();
  const [profile, setProfile] = useState("default");
  const [newPath, setNewPath] = useState("");
  const { settings: s, setSettings, save, saving } = useProfile(profile);
  const { data: hits } = useLoad(() => api.get("/events", { params: { honeypot: true, site: globalSite || undefined, limit: 50 } }).then((r) => r.data), [globalSite], 5000);
  const target = sites.find((x) => x.slug === profile) || sites.find((x) => x.attached) || sites[0];
  const locked = sites.find((x) => x.slug === profile)?.use_default_profile;

  if (!s) return <><PageTitle title="Web honeypots" /><Empty>Loading…</Empty></>;
  const hp = s.honeypots;
  const setHp = (patch) => setSettings({ ...s, honeypots: { ...hp, ...patch } });
  const add = () => { if (newPath.trim()) { setHp({ paths: [...hp.paths, "/" + newPath.trim().replace(/^\/+/, "")] }); setNewPath(""); } };

  return (
    <>
      <PageTitle title="Web honeypots" sub="Decoy paths no legitimate user ever visits. The WAF answers them itself with believable fake data, so nothing reaches the real site, and every visitor IP is tagged honeypot-touched. Real port honeypots (Cowrie, T-Pot) belong on a separate isolated machine."
        right={<button data-testid="honeypots-save-button" disabled={saving || locked} onClick={() => save(s)} className="inline-flex items-center gap-2 text-sm px-4 py-2 bg-emerald-500 text-emerald-950 font-medium rounded-sm hover:bg-emerald-400 disabled:opacity-40 transition-colors">{saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}Save</button>} />
      <ProfilePicker profile={profile} setProfile={setProfile} />
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <Panel className="xl:col-span-5" title="decoy paths" right={<div className="flex items-center gap-2"><span className="text-[11px] font-mono text-zinc-400">{hp.enabled ? "armed" : "off"}</span><Switch data-testid="honeypots-enable-switch" checked={hp.enabled} onCheckedChange={(v) => setHp({ enabled: v })} /></div>}>
          <div className="flex flex-col divide-y divide-white/[0.06]">
            {hp.paths.map((p) => (
              <div key={p} data-testid={`honeypot-path-${p}`} className="py-2.5 flex items-center gap-3">
                <span className="w-1.5 h-1.5 rounded-full bg-pink-500" />
                <div className="min-w-0 flex-1">
                  <div className="font-mono text-sm text-zinc-100">{p}</div>
                  <div className="text-[11px] text-zinc-500">{DECOY_NOTES[p] || "Fake directory listing with decoy files"}</div>
                </div>
                {target && <a href={wafUrl(target.slug, p)} target="_blank" rel="noreferrer" title="Trip it" data-testid={`honeypot-open-${p}`} className="text-zinc-500 hover:text-pink-400 transition-colors"><ExternalLink className="w-3.5 h-3.5" /></a>}
                <button onClick={() => setHp({ paths: hp.paths.filter((x) => x !== p) })} data-testid={`honeypot-remove-${p}`} className="text-zinc-600 hover:text-red-400 transition-colors"><X className="w-4 h-4" /></button>
              </div>
            ))}
          </div>
          <div className="flex gap-2 mt-4">
            <Input data-testid="honeypot-new-path-input" value={newPath} onChange={(e) => setNewPath(e.target.value)} onKeyDown={(e) => e.key === "Enter" && add()} placeholder="/old-backup.zip" className="h-9 font-mono text-xs bg-[#080c10] border-white/10 rounded-sm" />
            <button data-testid="honeypot-add-button" onClick={add} className="h-9 px-3 inline-flex items-center gap-1.5 text-xs font-mono border border-white/10 rounded-sm text-zinc-300 hover:text-emerald-300 hover:border-emerald-500/40 transition-colors"><Plus className="w-3.5 h-3.5" />Add</button>
          </div>
          <p className="text-[11px] text-zinc-500 mt-3">Tip: list decoys in robots.txt "Disallow:" lines. Scanners read robots.txt and walk straight into them.</p>
        </Panel>
        <Panel className="xl:col-span-7" title={`recent honeypot hits · ${hits?.length ?? 0}`} bodyClass="p-0">
          {hits && hits.length === 0 ? <Empty>Nobody has taken the bait yet.</Empty> : (
            <div data-testid="honeypot-hits-list" className="divide-y divide-white/[0.05] max-h-[60vh] overflow-auto soc-scroll">
              {(hits || []).map((e) => (
                <Link key={e.id} to={`/events/${e.id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-white/[0.03] transition-colors">
                  <Tag honey>{e.honeypot_path}</Tag>
                  <span className="font-mono text-xs text-zinc-200">{e.client_ip}</span>
                  <span className="text-[11px] text-zinc-500">{e.country}</span>
                  <span className="font-mono text-xs text-cyan-300">{e.method}</span>
                  {e.tools.map((t) => <Tag key={t} className="text-red-300 bg-red-500/10 border-red-500/30">{t}</Tag>)}
                  <span className="ml-auto text-[11px] font-mono text-zinc-500">{fmtDate(e.ts)}</span>
                </Link>
              ))}
            </div>
          )}
          <div className="px-4 py-3 border-t border-white/[0.06]"><Micro>all decoy content is fake sample data</Micro></div>
        </Panel>
      </div>
    </>
  );
}
