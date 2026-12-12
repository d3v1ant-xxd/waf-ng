import { useSearchParams, Link } from "react-router-dom";
import { Lock, Unlock } from "lucide-react";
import { toast } from "sonner";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { useApi, useLoad, fmtDate, fmtTime, errMsg } from "@/lib/api";
import { useSites } from "@/lib/siteContext";
import { PageTitle, Panel, Tag, ModuleTags, VerdictBadge, Empty, Micro } from "@/components/soc";

function JailPanel({ jail, reload }) {
  const api = useApi();
  const release = async (ip) => {
    try { await api.delete(`/jail/${ip}`); toast.success(`${ip} released`); reload(); } catch (e) { toast.error(errMsg(e)); }
  };
  return (
    <Panel title={`jail · ${jail?.length ?? 0} active`} testId="jail-panel" bodyClass="p-0">
      {!jail || jail.length === 0 ? <Empty>Nobody in jail. Honeypot visitors and rate-limit offenders land here automatically.</Empty> : (
        <div className="divide-y divide-white/[0.05]">
          {jail.map((j) => (
            <div key={j.ip} data-testid={`jail-row-${j.ip}`} className="flex flex-wrap items-center gap-3 px-4 py-2.5 text-xs">
              <Lock className="w-3.5 h-3.5 text-red-400" />
              <span className="font-mono text-zinc-100">{j.ip}</span>
              <span className="text-zinc-400">{j.reason}</span>
              <span className="text-zinc-500 font-mono">by {j.by} · strikes {j.strikes} · until {fmtDate(j.expires_at)}</span>
              <button data-testid={`jail-release-${j.ip}`} onClick={() => release(j.ip)} className="ml-auto inline-flex items-center gap-1.5 font-mono text-zinc-400 hover:text-emerald-300 transition-colors"><Unlock className="w-3.5 h-3.5" />release</button>
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}

function AttackerCard({ a, rank, onOpen, jailed, onJail }) {
  const danger = a.honeypot_hits > 0 || a.tools.length > 0;
  return (
    <button data-testid={`attacker-card-${a.ip}`} onClick={onOpen}
      className="text-left bg-[#0d131a] border border-white/[0.08] rounded-sm p-4 hover:border-red-500/40 transition-colors fade-up flex flex-col gap-3"
      style={{ animationDelay: `${Math.min(rank, 12) * 30}ms` }}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[10px] font-mono text-zinc-500">#{String(rank + 1).padStart(2, "0")} · {a.country} {a.country_name}</div>
          <div className="font-mono text-base text-zinc-100 truncate">{a.ip}</div>
        </div>
        <div className="text-right">
          <div className={`font-mono text-2xl font-semibold tabular-nums ${danger ? "text-red-400" : "text-amber-400"}`}>{a.total_score}</div>
          <Micro className="text-[9px]">total score</Micro>
        </div>
      </div>
      <div className="grid grid-cols-3 gap-2 text-center">
        <div className="bg-[#080c10] rounded-sm py-1.5"><div className="font-mono text-sm text-red-400">{a.would_block}</div><Micro className="text-[9px]">block</Micro></div>
        <div className="bg-[#080c10] rounded-sm py-1.5"><div className="font-mono text-sm text-amber-400">{a.suspicious}</div><Micro className="text-[9px]">susp</Micro></div>
        <div className="bg-[#080c10] rounded-sm py-1.5"><div className="font-mono text-sm text-pink-400">{a.honeypot_hits}</div><Micro className="text-[9px]">honey</Micro></div>
      </div>
      <ModuleTags modules={a.modules} />
      <div className="flex flex-wrap gap-1">
        {a.tags.map((t) => <Tag key={t} honey={t.includes("honeypot")}>{t}</Tag>)}
        {a.tools.map((t) => <Tag key={t} className="text-red-300 bg-red-500/10 border-red-500/30">{t}</Tag>)}
      </div>
      <div className="flex items-center justify-between gap-2">
        <div className="text-[10px] font-mono text-zinc-500">last seen {fmtDate(a.last_seen)} · {a.sites.join(", ")}</div>
        {jailed ? <Tag className="text-red-300 bg-red-500/10 border-red-500/30">jailed</Tag> : (
          <span role="button" tabIndex={0} data-testid={`attacker-jail-${a.ip}`} onClick={(ev) => { ev.stopPropagation(); onJail(a.ip); }} className="inline-flex items-center gap-1 text-[10px] font-mono text-zinc-400 hover:text-red-300 transition-colors"><Lock className="w-3 h-3" />jail 60m</span>
        )}
      </div>
    </button>
  );
}

function Timeline({ ip }) {
  const api = useApi();
  const { data } = useLoad(() => api.get(`/attackers/${ip}`).then((r) => r.data), [ip]);
  if (!data) return <Empty>Loading…</Empty>;
  return (
    <div className="max-h-[60vh] overflow-auto soc-scroll border-l border-white/10 ml-2 pl-4 flex flex-col gap-3" data-testid="attacker-timeline">
      {data.events.map((e) => (
        <Link key={e.id} to={`/events/${e.id}`} className="relative block group">
          <span className={`absolute -left-[21px] top-1.5 w-2.5 h-2.5 rounded-full ${e.honeypot ? "bg-pink-500" : e.verdict === "would_block" ? "bg-red-500" : e.verdict === "suspicious" ? "bg-amber-500" : "bg-emerald-500"}`} />
          <div className="text-[10px] font-mono text-zinc-500">{fmtDate(e.ts)} · {e.site}</div>
          <div className="font-mono text-xs text-zinc-200 group-hover:text-emerald-300 transition-colors truncate"><span className="text-cyan-300">{e.method}</span> {e.path}{e.query ? "?" + e.query : ""}</div>
          <div className="flex items-center gap-2 mt-1">{e.honeypot ? <Tag honey>honeypot</Tag> : <VerdictBadge verdict={e.verdict} />}<span className="font-mono text-[11px] text-zinc-400">score {e.score}</span><ModuleTags modules={e.modules.filter((m) => m !== "honeypot")} /></div>
        </Link>
      ))}
    </div>
  );
}

export default function AttackersPage() {
  const api = useApi();
  const { site } = useSites();
  const [params, setParams] = useSearchParams();
  const ip = params.get("ip");
  const { data } = useLoad(() => api.get("/attackers", { params: { site: site || undefined } }).then((r) => r.data), [site], 8000);
  const { data: jail, reload: reloadJail } = useLoad(() => api.get("/jail").then((r) => r.data), [], 8000);
  const jailedSet = new Set((jail || []).map((j) => j.ip));
  const jailIp = async (ip) => {
    try { await api.post("/jail", { ip, minutes: 60, reason: "manual" }); toast.success(`${ip} jailed for 60 minutes`); reloadJail(); } catch (e) { toast.error(errMsg(e)); }
  };

  return (
    <>
      <PageTitle title="Attackers" sub="Source IPs ranked by accumulated anomaly score. Honeypot visitors and rate-limit offenders are jailed automatically; in Enforce mode jailed IPs get a 403 (after the tarpit delay) for everything." />
      <JailPanel jail={jail} reload={reloadJail} />
      <Panel title={`ranked sources · ${data?.length ?? 0}`} bodyClass="p-4">
        {data && data.length === 0 ? <Empty>No malicious sources yet. Fire a burst from the playground.</Empty> : (
          <div data-testid="attackers-grid" className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4 gap-3">
            {(data || []).map((a, i) => <AttackerCard key={a.ip} a={a} rank={i} jailed={jailedSet.has(a.ip)} onJail={jailIp} onOpen={() => setParams({ ip: a.ip })} />)}
          </div>
        )}
      </Panel>
      <Dialog open={!!ip} onOpenChange={(o) => !o && setParams({})}>
        <DialogContent data-testid="attacker-dialog" className="bg-[#0d131a] border-white/10 max-w-2xl rounded-sm">
          <DialogHeader>
            <DialogTitle className="font-mono text-zinc-100">{ip}</DialogTitle>
            <DialogDescription className="text-zinc-400">Activity timeline, newest first ({fmtTime(new Date().toISOString())} now).</DialogDescription>
          </DialogHeader>
          {ip && <Timeline ip={ip} />}
        </DialogContent>
      </Dialog>
    </>
  );
}
